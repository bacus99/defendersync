<?php

/**
 * Cron-driven Defender findings sync.
 *
 * The sync is intentionally best-effort and never called from page rendering.
 * It runs as a GLPI automatic action via cronSync() and stores cached machine
 * and finding data locally so the Defender API is queried only from the cron
 * path.
 *
 * Multi-itemtype: Computer and NetworkEquipment are synced through the exact
 * same Defender /api/machines schema — network devices discovered via
 * Defender's authenticated SNMP scans are ordinary Machine entities, matched
 * by hostname exactly like a computer. Printers are NOT supported here: they
 * only appear via Microsoft Defender for IoT / Enterprise IoT, a separate
 * product with its own API and license, out of scope for this client.
 */
class PluginDefendersyncSync
{
    /** GLPI cron task name (dispatched as cron<Name>). */
    const CRON_NAME      = 'Sync';
    /** Default run frequency: once per day. */
    const CRON_FREQUENCY = DAY_TIMESTAMP;

    /**
     * Days a `remediated` finding is kept as history before the cron purges it.
     */
    const RETENTION_DAYS = 30;

    /**
     * Run-health job names (PluginDefendersyncRunhealth, since 1.3.0). The cron
     * pass is 'sync'; a manual "Sync now" on one item is recorded under its OWN
     * job name, never under 'sync', so one successful click can never become
     * the cron job's newest run / last success and hide failed nights from the
     * banner and the guards.
     */
    const RUN_JOB      = 'sync';
    const RUN_JOB_ITEM = 'sync_item';

    /**
     * A 'running' row older than this is a run that never finished. Must exceed
     * the longest legitimate cron pass (an unbatched pass over a large fleet
     * makes 3+ API calls per item against Defender's ~100 calls/minute limit,
     * so it can take hours) and stay below the cron frequency (24 h). Passed to
     * begin(), the guard and the banner alike. 12 hours.
     */
    const RUN_STUCK_AFTER = 43200;

    /**
     * FLOOR of the staleness window (banner, guards): 2 days, one missed night
     * tolerated. The effective window is runMaxAge() = max(this, 2 x the cron
     * task's configured frequency). Never pass this constant directly to the
     * banner or the guard: call runMaxAge() so both always see the same value.
     */
    const RUN_MAX_AGE = 172800;

    /**
     * Poison-item stall counter (batched mode only): after this many runs in a
     * row aborted by the circuit breaker on the same item, the item is parked
     * for one pass: counted in `skipped`, logged, and the run continues past
     * it. Stored next to the cursor (sync_stall_item / sync_stall_count).
     * It moves ONLY for a circuit-breaker abort: a permanent auth failure is
     * systemic (an expired secret would park a healthy first item) and a
     * per-item failure never holds the cursor (see run()). While a park is
     * active its record is never overwritten by a different item, and it is
     * cleared only when a run succeeds (success / partial).
     */
    const STALL_LIMIT = 3;

    /**
     * Not-found write cap (cron pass only): an item that currently has a real
     * Defender machine row may be flipped to "unmatched" by at most this share
     * of the run's known matched items (from MIN_FLIPS flips up, and never all
     * of them). See notFoundWriteAllowed().
     */
    const NOTFOUND_MAX_RATIO = 0.25;
    const NOTFOUND_MIN_FLIPS = 5;

    /**
     * Itemtypes the findings sync can target, mapped to their GLPI table.
     * Both tables carry the standard `id`/`name`/`is_deleted` columns this
     * sync relies on. Order here is the round-robin order used when batching
     * (see enabledItemtypes()/nextItemtype()).
     */
    const SUPPORTED_ITEMTYPES = [
        'Computer'         => 'glpi_computers',
        'NetworkEquipment' => 'glpi_networkequipments',
    ];

    /**
     * Per-run memo of Defender vuln id (CVE) → catalog row id (the catalog
     * table itself persists across runs; this only avoids repeated SELECTs).
     * @var array<string,int>
     */
    private static array $vulnCache = [];

    /** Per-process cache of runMaxAge(); reset at the top of every run(). */
    private static ?int $runMaxAgeCache = null;

    /** Per-item sweeps skipped by the run-health guard in this run(); reported in the run's summary line. */
    private static int $guardSkippedThisRun = 0;

    /** True once the guard's health verdict was computed for this run() (it does not change within a run). */
    private static bool $sweepChecked = false;

    /** The guard's refusal reason for this run(), or null when sweeps are allowed. */
    private static ?string $sweepRefusal = null;

    private static bool $guardWarned = false;

    /** Items of this run() that currently hold a real machine row (the not-found cap's reference population). */
    private static int $knownMatched = 0;

    /** Real-match -> "unmatched" flips attempted in this run() (counted before the cap decides). */
    private static int $flipsThisRun = 0;

    /** The not-found cap's refusal reason once it tripped in this run(), else null (sticky for the rest of the run). */
    private static ?string $notFoundCapReason = null;

    /**
     * Effective staleness window in seconds, shared by the banner and every
     * guard call: max(RUN_MAX_AGE, 2 x the configured frequency of this
     * plugin's cron task). Falls back to RUN_MAX_AGE when the task row is
     * missing or unreadable. Never throws.
     */
    public static function runMaxAge(): int
    {
        if (self::$runMaxAgeCache !== null) {
            return self::$runMaxAgeCache;
        }
        $age = self::RUN_MAX_AGE;
        try {
            $cron = new CronTask();
            if ($cron->getFromDBbyName(self::class, self::CRON_NAME)) {
                $frequency = (int) ($cron->fields['frequency'] ?? 0);
                if ($frequency > 0) {
                    $age = max($age, 2 * $frequency);
                }
            }
        } catch (\Throwable $e) {
            // keep the floor
        }
        return self::$runMaxAgeCache = $age;
    }

    /**
     * Run-health banner for every screen that shows synced data (Security tab,
     * global vulnerability list and detail page, config card). One wrapper so
     * every screen passes the same arguments:
     *  - showDetail = the viewer holds the config UPDATE right: the detail line
     *    carries the scrubbed upstream error text of the latest run, which is
     *    for administrators;
     *  - enabled = the scheduled sync is switched on (sync_enabled): a sync
     *    disabled on purpose must not show a permanent "last successful run N
     *    days ago". The guards are NOT affected by this: they keep asking the
     *    runs table (after a pause longer than the staleness window, or after
     *    a failed / aborted previous run, the first run after re-enabling
     *    does not sweep).
     * Right after the upgrade to 1.3.0 it shows "no completed run has been
     * recorded yet" until the first cron run has completed. Never throws.
     */
    public static function runHealthBanner(): string
    {
        try {
            return PluginDefendersyncRunhealth::banner(
                self::RUN_JOB,
                self::runMaxAge(),
                'DefenderSync',
                self::RUN_STUCK_AFTER,
                true,
                (bool) Session::haveRight('config', UPDATE),
                self::isSyncEnabled()
            );
        } catch (\Throwable $e) {
            return '';
        }
    }

    /** sync_enabled straight from the config row; true when it cannot be read (the banner then errs on the side of showing). */
    private static function isSyncEnabled(): bool
    {
        global $DB;
        try {
            foreach ($DB->request([
                'SELECT' => ['sync_enabled'],
                'FROM'   => 'glpi_plugin_defendersync_configs',
                'WHERE'  => ['id' => 1],
                'LIMIT'  => 1,
            ]) as $row) {
                return (bool) $row['sync_enabled'];
            }
        } catch (\Throwable $e) {
            // fall through
        }
        return true;
    }

    /**
     * Description shown in Setup > Automatic actions.
     * GLPI calls Itemtype::cronInfo($name) to build the label.
     */
    public static function cronInfo(string $name): array
    {
        if ($name === self::CRON_NAME) {
            return ['description' => __('Pull Defender machine details and findings', 'defendersync')];
        }
        return [];
    }

    /**
     * GLPI cron entry point. Dispatched by CronTask as cron<CRON_NAME>().
     * Returns >0 when work was done (GLPI marks the run "done"), 0 otherwise.
     *
     * Return contract unchanged since before 1.3.0: 1 when at least one item
     * was synced, 0 otherwise. That includes a failed or aborted run: those are
     * recorded in glpi_plugin_defendersync_runs and shown by the banner.
     * PluginDefendersyncRunhealth::cronReturn() would answer -1 for them; it is
     * deliberately not adopted: a negative return may be counted as a task
     * error by GLPI 12 (which disables a task after 5), an open question not
     * verified live. run() never throws past this callback.
     */
    public static function cronSync(CronTask $task): int
    {
        try {
            $volume = self::run();
        } catch (\Throwable $e) {
            self::log('Cron run FAILED outside the run record: ' . get_class($e) . ': ' . self::trimError($e->getMessage()));
            $volume = 0;
        }
        $task->addVolume($volume);
        return $volume > 0 ? 1 : 0;
    }

    /**
     * Sync every enabled itemtype. Returns the number of items processed.
     *
     * One run-health row per call (job 'sync'): begin() once the run can
     * really start, finish() on every path after that, exceptions included.
     * The early returns (sync disabled, not configured, no itemtype) happen
     * BEFORE begin(), so they record nothing.
     *
     * Cursor rule (batched mode only; unbatched runs have no cursor): the
     * batching cursor / active itemtype is HELD only for an 'aborted' run
     * (circuit breaker), a permanent auth failure and an unexpected error
     * outside the per-item loop. Every other outcome ADVANCES it: 'success',
     * 'partial', and a 'failed' run produced by per-item failures alone (every
     * item of the batch failed, no exception: the run is still recorded as
     * failed, but a batch whose items fail every night must not stay stuck).
     * The stall counter next to the cursor moves ONLY for a circuit-breaker
     * abort: after STALL_LIMIT aborts in a row on the same item, that item is
     * parked for one pass (counted in `skipped`, logged) so one poison item
     * cannot stall the sync forever. A permanent auth failure never moves it
     * (systemic), a parked item keeps its record until a run succeeds, and it
     * is cleared only by a success / partial run.
     *
     * Before 1.3.0 the cursor was saved on every path and a per-item failure
     * never stopped a run; a run could neither abort nor fail as a whole.
     *
     * A batch where every item was parked (processed 0, failed 0, skipped > 0)
     * is recorded as 'partial', not 'success': nothing was synced.
     */
    public static function run(): int
    {
        global $DB;

        // Unconditional start marker: if this line never appears in the log, the
        // GLPI scheduler is not invoking cronSync() at all (cron mode / setup),
        // as opposed to running but finding nothing to sync.
        self::log('Cron run started.');

        self::$runMaxAgeCache      = null;
        self::$guardSkippedThisRun = 0;
        self::$guardWarned         = false;
        self::$sweepChecked        = false;
        self::$sweepRefusal        = null;
        self::$knownMatched        = 0;
        self::$flipsThisRun        = 0;
        self::$notFoundCapReason   = null;

        $config = PluginDefendersyncConfig::getConfig();
        if (empty($config['sync_enabled'])) {
            self::log('Cron run skipped: findings sync is disabled in the configuration.');
            return 0;
        }

        $api = self::buildApi();
        if ($api === null) {
            self::log('DefenderSync cron skipped: plugin not configured.');
            return 0;
        }

        $itemtypes = self::enabledItemtypes($config);
        if (empty($itemtypes)) {
            self::log('DefenderSync cron skipped: no itemtype enabled for sync.');
            return 0;
        }

        // Batching: with a batch size set, only ONE itemtype is worked per run
        // (whichever is "active"), resuming after the stored cursor and
        // round-robining to the next configured itemtype once its fleet is
        // fully covered. With no batch size, every enabled itemtype's full
        // fleet is synced in this single run (pre-1.1.0 behavior, generalized).
        $batch      = (int) ($config['sync_batch_size'] ?? 0);
        $stallItem  = trim((string) ($config['sync_stall_item'] ?? ''));
        $stallCount = (int) ($config['sync_stall_count'] ?? 0);

        $runId   = PluginDefendersyncRunhealth::begin(self::RUN_JOB, 'cron', self::RUN_STUCK_AFTER);
        $counts  = ['processed' => 0, 'failed' => 0, 'skipped' => 0];
        $outcome = PluginDefendersyncRunhealth::OUTCOME_FAILED;
        $error   = '';

        $work        = [];
        $scanned     = 0;
        $matched     = 0;
        $current     = null;   // stall key of the item being processed
        $stalledAt   = null;   // stall key of the item a circuit-breaker abort stopped on (the only thing that moves the stall counter)
        $hold        = false;  // true = the cursor must not advance (abort, permanent auth failure, unexpected error)

        try {
            if ($batch <= 0) {
                foreach ($itemtypes as $itemtype) {
                    $work[] = [$itemtype, self::getSyncableItems($itemtype, 0, 0)];
                }
            } else {
                $active = in_array($config['sync_active_itemtype'], $itemtypes, true)
                    ? $config['sync_active_itemtype']
                    : $itemtypes[0];
                $cursor = (int) ($config['sync_cursor'] ?? 0);

                $items = self::getSyncableItems($active, $cursor, $batch);
                if (empty($items) && $cursor > 0) {
                    // End of this itemtype's fleet reached on a previous run — wrap.
                    $cursor = 0;
                    $items  = self::getSyncableItems($active, 0, $batch);
                }
                $work[] = [$active, $items];
            }

            self::$vulnCache = [];

            // Reference population of the not-found write cap (counted once,
            // from this plugin's own table, before any item is touched).
            self::$knownMatched = self::countKnownMatched($work);

            foreach ($work as [$itemtype, $items]) {
                foreach ($items as $item) {
                    $scanned++;
                    $key     = self::itemKey($itemtype, (int) ($item['id'] ?? 0));
                    $current = $key;

                    if ($batch > 0 && $stallCount >= self::STALL_LIMIT && $stallItem === $key) {
                        // Poison item: the last STALL_LIMIT runs were all aborted by
                        // the circuit breaker on it. Parked for this pass; tried
                        // again on the next full pass (once a run has succeeded).
                        self::log(sprintf(
                            '%s %s (#%d) parked: %d runs in a row aborted by the circuit breaker on it. Skipped for this pass.',
                            $itemtype,
                            trim((string) ($item['name'] ?? '')) ?: '(unnamed)',
                            (int) ($item['id'] ?? 0),
                            $stallCount
                        ));
                        $counts['skipped']++;
                        continue;
                    }

                    try {
                        $matched += self::syncItem($DB, $api, $itemtype, $item, true);
                        $counts['processed']++;
                    } catch (PluginDefendersyncRunabortedexception | PluginDefendersyncPermanentauthexception $e) {
                        // The breaker is open or the credentials are rejected: the
                        // run stops here, it must not carry on item by item.
                        throw $e;
                    } catch (\Throwable $e) {
                        // Best-effort: one item's API error must not abort the run.
                        $counts['failed']++;
                        self::log(sprintf(
                            'Sync failed for %s %s (#%d): %s',
                            $itemtype,
                            trim((string) ($item['name'] ?? '')) ?: '(unnamed)',
                            (int) ($item['id'] ?? 0),
                            self::trimError($e->getMessage())
                        ));
                    }
                }
            }

            $outcome = PluginDefendersyncRunhealth::outcomeFor($counts);
            if ($outcome === PluginDefendersyncRunhealth::OUTCOME_SUCCESS
                && $counts['processed'] === 0 && $counts['failed'] === 0 && $counts['skipped'] > 0) {
                // Every item of the batch was parked: nothing was synced, so this
                // is not a clean success.
                $outcome = PluginDefendersyncRunhealth::OUTCOME_PARTIAL;
            }
        } catch (PluginDefendersyncRunabortedexception $e) {
            // Circuit breaker: Defender (or the Entra token endpoint) is
            // unreachable. The exception skips the rest of the pass: no cursor
            // move, and the item it stopped on counts toward the stall limit.
            $outcome   = PluginDefendersyncRunhealth::OUTCOME_ABORTED;
            $error     = $e->getMessage();
            $stalledAt = $current;
            $hold      = true;
            self::log('Cron run ABORTED (cursor held): ' . self::trimError($error));
        } catch (PluginDefendersyncPermanentauthexception $e) {
            // 401 (or 403 on a list endpoint, or a rejected token request):
            // permanent, not retried. Systemic, not the item's fault: the
            // cursor is held but the stall counter does NOT move.
            $outcome = PluginDefendersyncRunhealth::OUTCOME_FAILED;
            $error   = $e->getMessage();
            $hold    = true;
            self::log('Cron run FAILED (cursor held): ' . self::trimError($error));
        } catch (\Throwable $e) {
            $outcome = PluginDefendersyncRunhealth::OUTCOME_FAILED;
            $error   = get_class($e) . ': ' . $e->getMessage();
            $hold    = true;
            self::log('Cron run FAILED unexpectedly (cursor held): ' . self::trimError($error));
        }

        // Retention purge, on the normal path only, in its own guard: a failing
        // purge is logged and can never turn the pass into 'failed' or hold the cursor.
        if (!$hold) {
            try {
                self::purgeRemediated($DB);
            } catch (\Throwable $e) {
                self::log('Retention purge failed (run outcome unaffected): ' . get_class($e) . ': ' . self::trimError($e->getMessage()));
            }
        }

        $guardNote = self::$guardSkippedThisRun > 0
            ? sprintf(' %d item(s) had a remediation / not-found write skipped by the run-health or not-found guard.', self::$guardSkippedThisRun)
            : '';
        $advance = !$hold && in_array($outcome, [
            PluginDefendersyncRunhealth::OUTCOME_SUCCESS,
            PluginDefendersyncRunhealth::OUTCOME_PARTIAL,
            PluginDefendersyncRunhealth::OUTCOME_FAILED,   // per-item failures alone (no exception): advances, still recorded as failed
        ], true);
        // Only a run that produced something clears the stall record; an advancing all-items-failed run keeps it.
        $clearStall = $advance && $outcome !== PluginDefendersyncRunhealth::OUTCOME_FAILED;

        // Persist the batching cursor / stall counter. Wrapped: whatever
        // happens here, finish() below must still close the run record.
        try {
            if ($batch > 0 && $work !== []) {
                [$activeItemtype, $activeItems] = $work[0];

                if ($advance) {
                    $passDone  = count($activeItems) < $batch;
                    $newCursor = $passDone ? 0 : (int) (end($activeItems)['id'] ?? 0);
                    $newActive = $passDone ? self::nextItemtype($itemtypes, $activeItemtype) : $activeItemtype;
                    self::saveCursor($newActive, $newCursor, $clearStall);

                    $cursorNote = $passDone
                        ? sprintf(' Batch of %d; cursor advanced (run %s), full pass complete, next run continues with %s.', $batch, $outcome, $newActive)
                        : sprintf(' Batch of %d; cursor advanced (run %s), next run resumes after #%d.', $batch, $outcome, $newCursor);
                } else {
                    // Held: abort, permanent auth failure or unexpected error.
                    // Only a circuit-breaker abort moves the stall counter.
                    if ($stalledAt !== null) {
                        self::saveStall($stalledAt, $stallItem, $stallCount);
                    }
                    $cursorNote = sprintf(
                        ' Batch of %d; cursor HELD (run %s)%s.',
                        $batch,
                        $outcome,
                        $stalledAt !== null ? ', stalled on ' . $stalledAt : ''
                    );
                }

                self::log(sprintf(
                    'Cron run finished (%s): %d item(s) scanned, %d matched a Defender machine, %d failed.%s Outcome: %s.%s',
                    $activeItemtype,
                    $scanned,
                    $matched,
                    $counts['failed'],
                    $cursorNote,
                    $outcome,
                    $guardNote
                ));
            } else {
                // No batching: no cursor to speak of; keep resetting it as before after a completed pass.
                if ($batch <= 0 && $advance) {
                    self::saveCursor($itemtypes[0], 0);
                }
                self::log(sprintf(
                    'Cron run finished: %d item(s) scanned across %s, %d matched a Defender machine, %d failed. Outcome: %s.%s',
                    $scanned,
                    implode(', ', $itemtypes),
                    $matched,
                    $counts['failed'],
                    $outcome,
                    $guardNote
                ));
            }
        } catch (\Throwable $e) {
            self::log('Cursor / stall counter update failed: ' . get_class($e) . ': ' . self::trimError($e->getMessage()));
        }

        PluginDefendersyncRunhealth::finish($runId, $outcome, $counts, $error);
        // Retention (90 days, each job's newest run and newest success are kept).
        // finish() also prunes on every 25th run id, but that is not tied to the
        // cron cadence; this makes it deterministic. Never throws.
        PluginDefendersyncRunhealth::prune();

        // Approval-queue claims stuck in "processing" go to needs_attention for
        // a human (the review queue is parked, so this is normally a no-op).
        try {
            PluginDefendersyncReview::flagStuck();
        } catch (\Throwable $e) {
            // never fails the run
        }

        return $counts['processed'];
    }

    /** Stall-counter key of one item: "<itemtype>#<id>". */
    private static function itemKey(string $itemtype, int $itemsId): string
    {
        return $itemtype . '#' . $itemsId;
    }

    /**
     * Gate for the per-item remediation / not-found sweeps of one cron pass
     * (markUnmatched, the stale-machine-row delete, sweepRemediated). An
     * ADDITIONAL gate on top of the existing logic: the circuit breaker did not
     * trip, and the 'sync' job has a fresh recorded success and its previous
     * run did not fail, abort or stay running (a previous 'partial' run does
     * not block: one permanently failing item must not block every per-item
     * sweep forever). The "list read to its end" condition is implicit: the API
     * client throws on a truncated or malformed list, and a sweep only runs
     * after every list of its item was read. The very first run after the
     * upgrade has no recorded success, so it never sweeps.
     *
     * The health verdict does not change within a run (the run's own row is
     * ignored), so it is computed once per run() and cached; the breaker is
     * re-checked on every call. A refusal is logged in full once per run, then
     * only counted (it goes into the run's summary line).
     */
    private static function runSweepAllowed(PluginDefendersyncDefenderapi $api): bool
    {
        if (!$api->tripped()) {
            if (!self::$sweepChecked) {
                // Fail closed: the verdict is cached only once it is known, and
                // any error while computing it is a refusal, never a pass.
                try {
                    PluginDefendersyncDestructiveguard::assertRunHealthy(
                        self::RUN_JOB,
                        self::runMaxAge(),
                        true,
                        true,
                        self::RUN_STUCK_AFTER
                    );
                } catch (\DomainException $e) {
                    self::$sweepRefusal = self::trimError($e->getMessage());
                } catch (\Throwable $e) {
                    self::$sweepRefusal = 'health check unavailable: ' . get_class($e);
                }
                self::$sweepChecked = true;
            }
            if (self::$sweepRefusal === null) {
                return true;
            }
        }

        self::$guardSkippedThisRun++;
        if (!self::$guardWarned) {
            self::$guardWarned = true;
            self::log('[guard] remediation / not-found sweeps skipped: '
                . ($api->tripped() ? 'the circuit breaker is open' : (string) self::$sweepRefusal)
                . ' (further skips in this run are counted, not logged one by one)');
        }
        return false;
    }

    /**
     * Number of distinct items among this run's item ids that currently have a
     * REAL machine row (defender_machine_id <> ''), counted from the plugin's
     * own assets table: the not-found cap's reference population. The id list
     * is chunked for the IN. On any error it returns 0, which makes the cap
     * refuse every flip (fail closed; self-heals on the next run).
     *
     * @param array<int,array{0:string,1:array<int,array>}> $work [itemtype, items] pairs of this run
     */
    private static function countKnownMatched(array $work): int
    {
        global $DB;

        try {
            $known = [];
            foreach ($work as [$itemtype, $items]) {
                $ids = [];
                foreach ($items as $item) {
                    $id = (int) ($item['id'] ?? 0);
                    if ($id > 0) {
                        $ids[] = $id;
                    }
                }
                foreach (array_chunk($ids, 500) as $chunk) {
                    foreach ($DB->request([
                        'SELECT' => ['items_id'],
                        'FROM'   => 'glpi_plugin_defendersync_assets',
                        'WHERE'  => [
                            'itemtype' => $itemtype,
                            'items_id' => $chunk,
                            'NOT'      => ['defender_machine_id' => ''],
                        ],
                    ]) as $row) {
                        $known[$itemtype . '#' . (int) $row['items_id']] = true;
                    }
                }
            }
            return count($known);
        } catch (\Throwable $e) {
            self::log('[guard] could not count the matched items (' . get_class($e) . '); not-found writes will be refused this run.');
            return 0;
        }
    }

    /**
     * Not-found write cap, cron pass only (the caller has already passed
     * runSweepAllowed()). A wrong-but-valid EMPTY answer to the hostname
     * search ({"value":[]}) is indistinguishable from "no such machine", and
     * would otherwise flip every matched item of the fleet to "unmatched" in
     * one night. An item that never matched needs no cap (its placeholder row
     * is only refreshed). For an item that currently holds a real machine row,
     * the flips of this run are counted and checked against the known matched
     * population (ratioGuard: 25%, from 5 flips up, never the whole
     * population). Once tripped it stays tripped for the rest of the run: the
     * not-found write and the stale-machine-row delete are skipped, counted in
     * guardSkippedThisRun, and ONE line is logged. Flips already written
     * before the cap tripped are not rolled back (the next healthy run
     * re-matches them). A manual "Sync now" never reaches this.
     */
    private static function notFoundWriteAllowed($DB, string $itemtype, int $itemsId): bool
    {
        if (self::$notFoundCapReason !== null) {
            self::$guardSkippedThisRun++;
            return false;
        }

        $hasRealRow = false;
        foreach ($DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_assets',
            'WHERE'  => [
                'itemtype' => $itemtype,
                'items_id' => $itemsId,
                'NOT'      => ['defender_machine_id' => ''],
            ],
            'LIMIT'  => 1,
        ]) as $row) {
            $hasRealRow = true;
        }
        if (!$hasRealRow) {
            return true;
        }

        self::$flipsThisRun++;
        $reason = PluginDefendersyncDestructiveguard::ratioGuard(
            self::$flipsThisRun,
            self::$knownMatched,
            self::NOTFOUND_MAX_RATIO,
            self::NOTFOUND_MIN_FLIPS,
            true
        );
        if ($reason === null) {
            return true;
        }

        self::$notFoundCapReason = $reason;
        self::$guardSkippedThisRun++;
        self::log('[guard] not-found writes capped: ' . $reason
            . ' (further not-found writes in this run are skipped and counted, not logged one by one)');
        return false;
    }

    /**
     * Itemtypes enabled for sync (config `sync_itemtypes`, comma list),
     * filtered to what this plugin actually supports. Falls back to
     * ['Computer'] if the stored value is empty/invalid — never silently
     * syncs zero itemtypes because of a bad config value.
     *
     * @return string[]
     */
    private static function enabledItemtypes(array $config): array
    {
        $configured = array_filter(array_map('trim', explode(',', (string) ($config['sync_itemtypes'] ?? ''))));
        $supported  = array_keys(self::SUPPORTED_ITEMTYPES);

        $enabled = array_values(array_intersect($supported, $configured));
        return !empty($enabled) ? $enabled : ['Computer'];
    }

    /** Round-robin: the itemtype after $current in $itemtypes (wraps to the first). */
    private static function nextItemtype(array $itemtypes, string $current): string
    {
        $pos = array_search($current, $itemtypes, true);
        if ($pos === false) {
            return $itemtypes[0];
        }
        return $itemtypes[($pos + 1) % count($itemtypes)];
    }

    /**
     * Persist the batching cursor and which itemtype it refers to. Called after
     * a pass that advances ('success', 'partial', or 'failed' by per-item
     * failures alone). $clearStall is true only for a pass that produced
     * something ('success' / 'partial'): it then also clears the stall
     * counter, so a park lasts until a run succeeds.
     */
    private static function saveCursor(string $itemtype, int $cursor, bool $clearStall = true): void
    {
        global $DB;

        $values = [
            'sync_active_itemtype' => $itemtype,
            'sync_cursor'          => $cursor,
        ];
        if ($clearStall && self::stallColumnsExist()) {
            $values['sync_stall_item']  = '';
            $values['sync_stall_count'] = 0;
        }

        $DB->update('glpi_plugin_defendersync_configs', $values, ['id' => 1]);
    }

    /**
     * Move the stall counter next to the (held) cursor: a circuit-breaker abort
     * stopped on $key. Same item as last time = count + 1, a different one
     * starts at 1, EXCEPT while a park is active (the stored item reached
     * STALL_LIMIT): that record stays until a run succeeds, it is never
     * replaced by a different item.
     */
    private static function saveStall(string $key, string $previousItem, int $previousCount): void
    {
        global $DB;

        if (!self::stallColumnsExist()) {
            return;
        }
        if ($previousItem !== '' && $previousItem !== $key && $previousCount >= self::STALL_LIMIT) {
            return;
        }

        $DB->update('glpi_plugin_defendersync_configs', [
            'sync_stall_item'  => mb_substr($key, 0, 120),
            'sync_stall_count' => $previousItem === $key ? $previousCount + 1 : 1,
        ], ['id' => 1]);
    }

    /** True when the 1.3.0 stall-counter columns exist (the upgrade ran); cached per process. */
    private static function stallColumnsExist(): bool
    {
        global $DB;
        static $exists = null;
        if ($exists === null) {
            try {
                $exists = (bool) $DB->fieldExists('glpi_plugin_defendersync_configs', 'sync_stall_count');
            } catch (\Throwable $e) {
                return false;
            }
        }
        return $exists;
    }

    /**
     * Retention: purge remediated findings older than RETENTION_DAYS.
     * Itemtype-agnostic — the vulnerabilities_items table already carries
     * itemtype/items_id, so one delete covers every synced itemtype.
     */
    private static function purgeRemediated($DB): void
    {
        $cutoff = date('Y-m-d H:i:s', time() - self::RETENTION_DAYS * DAY_TIMESTAMP);
        $DB->delete('glpi_plugin_defendersync_vulnerabilities_items', [
            'status' => 'remediated',
            ['last_seen' => ['<', $cutoff]],
        ]);
        $purged = PluginDefendersyncDestructiveguard::affectedRows();   // read right after the delete
        if ($purged > 0) {
            self::log(sprintf('Purged %d remediated finding(s) older than %d days.', $purged, self::RETENTION_DAYS));
        }
    }

    /**
     * Collapse a Defender error to a single readable log line. HTTP errors
     * carry a multi-line JSON body; keep it short so the log stays scannable.
     */
    private static function trimError(string $message): string
    {
        $message = preg_replace('/\s+/', ' ', trim($message)) ?? $message;
        return mb_strlen($message) > 300 ? mb_substr($message, 0, 300) . '…' : $message;
    }

    /**
     * On-demand sync of a single item (the "Sync now" button on the Defender
     * Security tab). Same code path as the cron, scoped to one item. Returns
     * the number of Defender machines matched/synced.
     *
     * Interactive: one HTTP attempt per call (max_attempts 1), so a retry plus
     * the timeout cannot add up beyond the request's time limit. It is recorded
     * in the runs table under its OWN job, 'sync_item' (trigger 'manual'),
     * never under the cron job 'sync'. The run-health guard is not applied to
     * the per-item sweeps it can still make (an event-driven single-item
     * refresh, not a run-driven sweep): what protects it is that a non-JSON,
     * wrong-shape or truncated answer is a failure, never an empty list.
     *
     * @throws RuntimeException when the plugin is unconfigured, the itemtype
     *                          isn't supported, the item does not exist, or the
     *                          Defender calls fail (a breaker trip or a
     *                          rejected credential included).
     */
    public static function syncOne(string $itemtype, int $itemsId): int
    {
        global $DB;

        if (!isset(self::SUPPORTED_ITEMTYPES[$itemtype])) {
            throw new RuntimeException(sprintf(__('Unsupported itemtype: %s', 'defendersync'), $itemtype));
        }

        $api = self::buildApi(['max_attempts' => 1]);
        if ($api === null) {
            throw new RuntimeException(__('DefenderSync is not configured', 'defendersync'));
        }

        $item = $DB->request([
            'SELECT' => ['id', 'name'],
            'FROM'   => self::SUPPORTED_ITEMTYPES[$itemtype],
            'WHERE'  => ['id' => $itemsId],
            'LIMIT'  => 1,
        ])->current();

        if (!$item) {
            throw new RuntimeException(__('Item not found', 'defendersync'));
        }

        self::log(sprintf('Manual sync requested for %s %s.', $itemtype, $item['name'] ?? ('#' . $itemsId)));

        $runId  = PluginDefendersyncRunhealth::begin(self::RUN_JOB_ITEM, 'manual', self::RUN_STUCK_AFTER);
        $counts = ['processed' => 0, 'failed' => 0, 'skipped' => 0];

        try {
            $matched = self::syncItem($DB, $api, $itemtype, $item);
        } catch (PluginDefendersyncRunabortedexception $e) {
            $counts['failed'] = 1;
            PluginDefendersyncRunhealth::finish($runId, PluginDefendersyncRunhealth::OUTCOME_ABORTED, $counts, $e->getMessage());
            self::log(sprintf('Manual sync of %s #%d ABORTED: %s', $itemtype, $itemsId, self::trimError($e->getMessage())));
            throw $e;
        } catch (\Throwable $e) {
            $counts['failed'] = 1;
            PluginDefendersyncRunhealth::finish($runId, PluginDefendersyncRunhealth::OUTCOME_FAILED, $counts, $e->getMessage());
            self::log(sprintf('Manual sync of %s #%d FAILED: %s: %s', $itemtype, $itemsId, get_class($e), self::trimError($e->getMessage())));
            throw $e;
        }

        $counts['processed'] = 1;
        PluginDefendersyncRunhealth::finish($runId, PluginDefendersyncRunhealth::OUTCOME_SUCCESS, $counts);

        return $matched;
    }

    /**
     * Build the API client from the stored config, or null when unconfigured.
     * One client (and so one circuit breaker) per run: the cron builds it
     * once per run(), "Sync now" once per click. Timeouts are passed by the
     * client's own defaults (CONNECT_TIMEOUT / TIMEOUT).
     *
     * @param array<string,mixed> $httpOptions Overrides for the resilient HTTP client; interactive callers pass ['max_attempts' => 1].
     */
    private static function buildApi(array $httpOptions = []): ?PluginDefendersyncDefenderapi
    {
        $config = PluginDefendersyncConfig::getConfig();
        if (!PluginDefendersyncConfig::isConfigured($config)) {
            return null;
        }

        return new PluginDefendersyncDefenderapi(
            $config['api_url'],
            $config['tenant_id'],
            $config['client_id'],
            $config['client_secret'],
            (bool) ($config['ssl_verify'] ?? true),
            $httpOptions + [
                'connect_timeout' => PluginDefendersyncDefenderapi::CONNECT_TIMEOUT,
                'timeout'         => PluginDefendersyncDefenderapi::TIMEOUT,
            ]
        );
    }

    /**
     * Sync one item (Computer or NetworkEquipment row). Returns the number of
     * Defender machines matched/synced for it (0 when no machine matched the
     * hostname).
     *
     * $runDriven is true only for the cron pass: its remediation / not-found
     * sweeps (markUnmatched, the stale-machine-row delete, sweepRemediated) are
     * then additionally gated by runSweepAllowed() (and the not-found write by
     * notFoundWriteAllowed(), which also stops the stale-machine-row delete
     * once it tripped). A manual "Sync now" is an
     * event-driven single-item refresh with no run to be healthy, and is not
     * gated (see syncOne()).
     */
    private static function syncItem($DB, PluginDefendersyncDefenderapi $api, string $itemtype, array $item, bool $runDriven = false): int
    {
        $itemsId   = (int) ($item['id'] ?? 0);
        $itemName  = trim((string) ($item['name'] ?? ''));

        if ($itemsId <= 0 || $itemName === '') {
            return 0;
        }

        // Switch stacks/clusters: GLPI inventories each physical unit as its
        // own NetworkEquipment (own serial, own rack position — e.g.
        // "CTN1-SW-01 - Switch 2 - 2"), but the stack presents ONE network
        // identity, so Defender only ever sees the base hostname
        // ("CTN1-SW-01"). Search on the base name; every stack member then
        // resolves to the same machine and shares its exposure/findings.
        $hostname = self::baseHostname($itemtype, $itemName);

        $machineIds = $api->findMachineIdsByHostname($hostname);
        if (empty($machineIds)) {
            self::log(sprintf(
                'No Defender machine found for %s %s%s.',
                $itemtype,
                $itemName,
                $hostname !== $itemName ? ' (searched hostname "' . $hostname . '")' : ''
            ));
            // Record the miss so the UI can say "checked, no match" (with a
            // date) instead of being indistinguishable from "never synced".
            // A "not found" write: in the cron pass it needs the run-health gate
            // AND the not-found cap (a wrong empty answer must not unmatch the fleet).
            if (!$runDriven
                || (self::runSweepAllowed($api) && self::notFoundWriteAllowed($DB, $itemtype, $itemsId))) {
                self::markUnmatched($DB, $itemtype, $itemsId);
            }
            return 0;
        }

        // One verdict per item for the cron pass; always allowed for "Sync now".
        $sweepAllowed = !$runDriven || self::runSweepAllowed($api);

        // Once the not-found cap tripped in this run, the source is not trusted
        // for the rest of it: the stale-machine-row delete is skipped too.
        $staleRowDeleteAllowed = $sweepAllowed;
        if ($sweepAllowed && $runDriven && self::$notFoundCapReason !== null) {
            $staleRowDeleteAllowed = false;
            self::$guardSkippedThisRun++;
        }

        // Drop the unmatched placeholder and any machine rows whose Defender id
        // no longer matches (renamed host, stale match) in one shot.
        if ($staleRowDeleteAllowed) {
            $DB->delete('glpi_plugin_defendersync_assets', [
                'itemtype' => $itemtype,
                'items_id' => $itemsId,
                'NOT'      => ['defender_machine_id' => array_map('strval', $machineIds)],
            ]);
        }

        // Multiple Defender machines for one hostname → flag every row ambiguous.
        $matchStatus = count($machineIds) > 1 ? 'ambiguous' : 'matched';

        $seenItems  = [];
        $vulnsFound = 0;   // entries Defender returned, usable or not (see the sweep below)
        foreach ($machineIds as $machineId) {
            $machineData = $api->getMachine($machineId);
            $vulns = $api->getMachineVulnerabilities($machineId);
            $vulnsFound += count($vulns);

            // Detection proof (which installed software triggers each CVE).
            // Optional: needs Vulnerability.Read.All; null = lookup failed.
            $proofByCve = self::fetchEvidence($api, $machineId);

            self::upsertAsset($DB, $itemtype, $itemsId, $machineId, $machineData, $vulns, $matchStatus);

            foreach ($vulns as $vuln) {
                if (!is_array($vuln)) {
                    continue;
                }
                $itemId = self::upsertFinding($DB, $itemtype, $itemsId, $vuln, $proofByCve);
                if ($itemId > 0) {
                    $seenItems[$itemId] = true;
                }
            }
        }

        // Findings present on an earlier sync but absent now → remediated
        // (kept as history, never deleted). Reached only after every list of
        // this item was read completely (a truncated or malformed answer throws
        // before this point); in the cron pass also behind the run-health gate.
        //
        // A non-empty findings answer in which no entry produced a usable row (no
        // CVE id) is a malformed answer, not "everything is fixed": with $seenItems
        // empty the sweep has no NOT clause and would flip every open finding of
        // the item. Only an EMPTY answer (the machine really has no open findings)
        // or one with at least one usable entry may sweep. The run-health gate does
        // not catch this (a malformed-but-successful answer is a healthy run).
        $listUsable = $vulnsFound === 0 || $seenItems !== [];
        if (!$listUsable) {
            self::log(sprintf(
                'Remediation sweep skipped for %s %s: Defender returned %d finding(s) but none had a usable CVE id.',
                $itemtype,
                $itemName,
                $vulnsFound
            ));
        } elseif ($sweepAllowed) {
            self::sweepRemediated($DB, $itemtype, $itemsId, array_keys($seenItems));
        }

        self::log(sprintf(
            'Synced %s %s: %d machine(s), %d finding(s).',
            $itemtype,
            $itemName,
            count($machineIds),
            count($seenItems)
        ));

        return count($machineIds);
    }

    private static function upsertAsset($DB, string $itemtype, int $itemsId, string $machineId, array $machineData, array $vulns, string $matchStatus = 'matched'): int
    {
        // Defender machine detail: riskScore and exposureLevel are enum strings
        // (None/Informational/Low/Medium/High); lastSeen is an ISO timestamp.
        // Severity counts are NOT on the machine object — derive them from the
        // findings list. healthStatus/onboardingStatus/osPlatform/osVersion/
        // deviceValue/agentVersion/machineTags/defenderAvStatus ("Device
        // Status") are inline on the same payload, no extra API call.
        $riskScore     = self::extractText($machineData['riskScore'] ?? '');
        $exposureLevel = self::extractText($machineData['exposureLevel'] ?? '');
        $lastSeen      = self::extractDate($machineData['lastSeen'] ?? null);
        $healthStatus  = self::extractText($machineData['healthStatus'] ?? '');
        $onboarding    = self::extractText($machineData['onboardingStatus'] ?? '');
        $osPlatform    = self::extractText($machineData['osPlatform'] ?? '');
        $osVersion     = self::extractText($machineData['osVersion'] ?? '') ?: self::extractText($machineData['version'] ?? '');
        $deviceValue   = self::extractText($machineData['deviceValue'] ?? '');
        $agentVersion  = self::extractText($machineData['agentVersion'] ?? '');
        $machineTags   = self::extractTags($machineData['machineTags'] ?? null);
        $defenderAv    = self::extractText($machineData['defenderAvStatus'] ?? '');
        $counts        = self::countBySeverity($vulns);

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_assets',
            'WHERE'  => ['itemtype' => $itemtype, 'items_id' => $itemsId, 'defender_machine_id' => $machineId],
            'LIMIT'  => 1,
        ])->current();

        if (!empty($existing['id'])) {
            $DB->update('glpi_plugin_defendersync_assets', [
                'risk_score'           => mb_substr($riskScore, 0, 32),
                'exposure_level'       => mb_substr($exposureLevel, 0, 32),
                'critical_count'       => $counts['critical'],
                'high_count'           => $counts['high'],
                'medium_count'         => $counts['medium'],
                'low_count'            => $counts['low'],
                'exploits_count'       => $counts['exploits'],
                'last_seen'            => $lastSeen,
                'match_status'         => $matchStatus,
                'sensor_health_status' => mb_substr($healthStatus, 0, 32),
                'onboarding_status'    => mb_substr($onboarding, 0, 32),
                'os_platform'          => mb_substr($osPlatform, 0, 64),
                'os_version'           => mb_substr($osVersion, 0, 32),
                'device_value'         => mb_substr($deviceValue, 0, 16),
                'agent_version'        => mb_substr($agentVersion, 0, 32),
                'machine_tags'         => mb_substr($machineTags, 0, 255),
                'defender_av_status'   => mb_substr($defenderAv, 0, 32),
            ], ['id' => (int) $existing['id']]);
            return (int) $existing['id'];
        }

        $insertId = $DB->insert('glpi_plugin_defendersync_assets', [
            'itemtype'             => $itemtype,
            'items_id'             => $itemsId,
            'defender_machine_id'  => mb_substr($machineId, 0, 64),
            'risk_score'           => mb_substr($riskScore, 0, 32),
            'exposure_level'       => mb_substr($exposureLevel, 0, 32),
            'critical_count'       => $counts['critical'],
            'high_count'           => $counts['high'],
            'medium_count'         => $counts['medium'],
            'low_count'            => $counts['low'],
            'exploits_count'       => $counts['exploits'],
            'last_seen'            => $lastSeen,
            'match_status'         => $matchStatus,
            'sensor_health_status' => mb_substr($healthStatus, 0, 32),
            'onboarding_status'    => mb_substr($onboarding, 0, 32),
            'os_platform'          => mb_substr($osPlatform, 0, 64),
            'os_version'           => mb_substr($osVersion, 0, 32),
            'device_value'         => mb_substr($deviceValue, 0, 16),
            'agent_version'        => mb_substr($agentVersion, 0, 32),
            'machine_tags'         => mb_substr($machineTags, 0, 255),
            'defender_av_status'   => mb_substr($defenderAv, 0, 32),
        ]);

        return (int) $insertId;
    }

    /**
     * Record an unmatched sync attempt: replace this item's machine rows
     * with a single placeholder (defender_machine_id = '', match_status =
     * 'unmatched'). date_sync auto-updates, so the UI can show WHEN the miss
     * was last checked. Findings history rows are left untouched.
     */
    private static function markUnmatched($DB, string $itemtype, int $itemsId): void
    {
        $DB->delete('glpi_plugin_defendersync_assets', [
            'itemtype' => $itemtype,
            'items_id' => $itemsId,
            'NOT'      => ['defender_machine_id' => ''],
        ]);

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_assets',
            'WHERE'  => ['itemtype' => $itemtype, 'items_id' => $itemsId, 'defender_machine_id' => ''],
            'LIMIT'  => 1,
        ])->current();

        $zeros = [
            'risk_score'           => '',
            'exposure_level'       => '',
            'critical_count'       => 0,
            'high_count'           => 0,
            'medium_count'         => 0,
            'low_count'            => 0,
            'exploits_count'       => 0,
            'last_seen'            => null,
            'match_status'         => 'unmatched',
            'sensor_health_status' => '',
            'onboarding_status'    => '',
            'os_platform'          => '',
            'os_version'           => '',
            'device_value'         => '',
            'agent_version'        => '',
            'machine_tags'         => '',
            'defender_av_status'   => '',
        ];

        if (!empty($existing['id'])) {
            $DB->update('glpi_plugin_defendersync_assets', $zeros, ['id' => (int) $existing['id']]);
        } else {
            $DB->insert('glpi_plugin_defendersync_assets', $zeros + [
                'itemtype'            => $itemtype,
                'items_id'            => $itemsId,
                'defender_machine_id' => '',
            ]);
        }
    }

    /**
     * Upsert the "Vulnerable Item" (N-N row) for one finding on one item.
     * Returns the item row id (0 when the finding carries no vuln id).
     *
     * Reappearing findings flip back to `vulnerable` and refresh last_seen;
     * first_seen is set once and never touched again.
     *
     * @param array<string,string>|null $proofByCve CVE → evidence text; null
     *        when the evidence lookup failed (existing proof left unchanged).
     */
    private static function upsertFinding($DB, string $itemtype, int $itemsId, array $vuln, ?array $proofByCve = null): int
    {
        $vulnId = self::extractText($vuln['id'] ?? '');
        if ($vulnId === '') {
            return 0;
        }

        $catalogId = self::ensureVulnerability($DB, $vulnId, $vuln);
        if ($catalogId <= 0) {
            return 0;
        }

        $now = date('Y-m-d H:i:s');

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_vulnerabilities_items',
            'WHERE'  => [
                'plugin_defendersync_vulnerabilities_id' => $catalogId,
                'itemtype'                               => $itemtype,
                'items_id'                               => $itemsId,
            ],
            'LIMIT'  => 1,
        ])->current();

        if (!empty($existing['id'])) {
            $update = [
                'status'    => 'vulnerable',
                'last_seen' => $now,
            ];
            // null map = evidence lookup failed → keep whatever proof we had.
            if ($proofByCve !== null) {
                $update['proof'] = $proofByCve[strtoupper($vulnId)] ?? '';
            }
            $DB->update('glpi_plugin_defendersync_vulnerabilities_items', $update, ['id' => (int) $existing['id']]);
            return (int) $existing['id'];
        }

        return (int) $DB->insert('glpi_plugin_defendersync_vulnerabilities_items', [
            'plugin_defendersync_vulnerabilities_id' => $catalogId,
            'itemtype'                               => $itemtype,
            'items_id'                               => $itemsId,
            'status'                                 => 'vulnerable',
            'proof'                                  => $proofByCve !== null ? ($proofByCve[strtoupper($vulnId)] ?? '') : '',
            'first_seen'                             => $now,
            'last_seen'                              => $now,
        ]);
    }

    /**
     * Detection proof for every CVE on one machine, from
     * /api/vulnerabilities/machinesVulnerabilities: which installed software
     * (vendor, product, version) triggers the CVE, plus the fixing KB when
     * Defender knows one. The Defender analogue of Nexpose's results[].proof.
     *
     * Best-effort: the endpoint needs the EXTRA Vulnerability.Read.All
     * permission — on failure this returns null (logged once per machine) and
     * the sync keeps running; stored proofs are then left untouched.
     *
     * @return array<string,string>|null CVE (uppercase) → proof text, or null
     *                                   when the lookup failed.
     */
    private static function fetchEvidence(PluginDefendersyncDefenderapi $api, string $machineId): ?array
    {
        try {
            $lines   = [];
            $entries = $api->getMachineVulnerabilityEvidence($machineId);
            foreach ($entries as $entry) {
                if (!is_array($entry)) {
                    continue;
                }
                $cve = strtoupper(self::extractText($entry['cveId'] ?? ''));
                if ($cve === '') {
                    continue;
                }

                $parts = array_filter([
                    self::extractText($entry['productVendor'] ?? ''),
                    self::extractText($entry['productName'] ?? ''),
                    self::extractText($entry['productVersion'] ?? ''),
                ], static function (string $value): bool {
                    return $value !== '';
                });
                $line = implode(' ', $parts);

                $kb = self::extractText($entry['fixingKbId'] ?? '');
                if ($kb !== '') {
                    $line .= ($line !== '' ? ' — ' : '') . 'fixing KB ' . $kb;
                }

                if ($line !== '') {
                    // Keyed set: the same product can be reported per user/path.
                    $lines[$cve][$line] = true;
                }
            }

            $out = [];
            foreach ($lines as $cve => $set) {
                $joined = implode("\n", array_keys($set));
                $out[$cve] = mb_strlen($joined) > 8000 ? mb_substr($joined, 0, 8000) . '…' : $joined;
            }
            // A non-empty answer from which nothing usable came out is a malformed
            // answer, not "no proof": returning [] would make upsertFinding() blank
            // every stored proof. null = lookup unusable, stored proofs untouched.
            if ($out === [] && count($entries) > 0) {
                self::log('Evidence lookup for machine ' . $machineId . ' returned ' . count($entries)
                    . ' entr(y/ies) but none was usable — stored proofs left unchanged.');
                return null;
            }
            return $out;
        } catch (PluginDefendersyncRunabortedexception | PluginDefendersyncPermanentauthexception $e) {
            // An open breaker or a rejected token is not "evidence is optional":
            // it stops the run (the item must not carry on with empty proofs).
            throw $e;
        } catch (\Throwable $e) {
            self::log(
                'Evidence lookup failed for machine ' . $machineId . ': ' . self::trimError($e->getMessage())
                . ' (endpoint needs Vulnerability.Read.All — stored proofs left unchanged).'
            );
            return null;
        }
    }

    /**
     * Resolve a Defender vuln id (CVE) to its catalog row id, creating the row
     * on first encounter from the INLINE detail the findings payload already
     * carries (no extra API call, unlike Nexpose). The catalog persists across
     * runs. Memoized per run in $vulnCache (vulnId → row id).
     */
    private static function ensureVulnerability($DB, string $vulnId, array $vuln): int
    {
        if (isset(self::$vulnCache[$vulnId])) {
            return self::$vulnCache[$vulnId];
        }

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_vulnerabilities',
            'WHERE'  => ['defender_vuln_id' => $vulnId],
            'LIMIT'  => 1,
        ])->current();

        if (!empty($existing['id'])) {
            return self::$vulnCache[$vulnId] = (int) $existing['id'];
        }

        // Defender vulnerability entity: id/name are the CVE, description is
        // the advisory text, cvssV3 is numeric, publicExploit is a bool.
        $title       = self::extractText($vuln['name'] ?? '') ?: $vulnId;
        $severity    = self::extractText($vuln['severity'] ?? '');
        $cvss        = self::extractCvss($vuln['cvssV3'] ?? null);
        $exploitable = !empty($vuln['publicExploit']);
        $cve         = self::extractCve($vuln);
        $publishedTs = self::extractDate($vuln['publishedOn'] ?? null);
        $published   = $publishedTs !== null ? substr($publishedTs, 0, 10) : null;
        $description = self::extractText($vuln['description'] ?? '');

        $insertId = (int) $DB->insert('glpi_plugin_defendersync_vulnerabilities', [
            'defender_vuln_id' => mb_substr($vulnId, 0, 255),
            'cve'              => mb_substr($cve, 0, 64),
            'title'            => $title,
            'severity'         => $severity,
            'cvss'             => $cvss,
            'exploitable'      => $exploitable ? 1 : 0,
            'published'        => $published,
            'description'      => $description,
        ]);

        return self::$vulnCache[$vulnId] = $insertId;
    }

    /**
     * Flip this item's findings that were NOT seen in the current sync from
     * `vulnerable` to `remediated`. History rows are never deleted.
     *
     * @param int[] $seenItemIds N-N row ids touched by this sync
     */
    private static function sweepRemediated($DB, string $itemtype, int $itemsId, array $seenItemIds): void
    {
        $where = [
            'itemtype' => $itemtype,
            'items_id' => $itemsId,
            'status'   => 'vulnerable',
        ];
        if (!empty($seenItemIds)) {
            $where['NOT'] = ['id' => array_map('intval', $seenItemIds)];
        }

        $DB->update('glpi_plugin_defendersync_vulnerabilities_items', [
            'status' => 'remediated',
        ], $where);
    }

    /**
     * Count the findings by Defender severity (Critical/High/Medium/Low) and
     * the publicly-exploitable ones.
     *
     * @param array<int,mixed> $vulns
     * @return array{critical:int,high:int,medium:int,low:int,exploits:int}
     */
    private static function countBySeverity(array $vulns): array
    {
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'exploits' => 0];

        foreach ($vulns as $vuln) {
            if (!is_array($vuln)) {
                continue;
            }
            $severity = strtolower(self::extractText($vuln['severity'] ?? ''));
            if (isset($counts[$severity])) {
                $counts[$severity]++;
            }
            if (!empty($vuln['publicExploit'])) {
                $counts['exploits']++;
            }
        }

        return $counts;
    }

    /**
     * Normalize the numeric cvssV3 score to a short string ('' when absent).
     */
    private static function extractCvss($cvss): string
    {
        if (is_numeric($cvss) && (float) $cvss > 0) {
            return (string) $cvss;
        }
        return '';
    }

    /**
     * Extract the CVE identifier: Defender vuln ids ARE CVE ids
     * (e.g. "CVE-2021-34527"). Returns '' for non-CVE ids.
     */
    private static function extractCve(array $v): string
    {
        if (preg_match('/CVE-\d{4}-\d+/i', self::extractText($v['id'] ?? ''), $m)) {
            return strtoupper($m[0]);
        }
        if (preg_match('/CVE-\d{4}-\d+/i', self::extractText($v['name'] ?? ''), $m)) {
            return strtoupper($m[0]);
        }
        return '';
    }

    /**
     * Items of the given itemtype to sync, id-ordered so the batching cursor
     * is stable.
     *
     * @param string $itemtype One of self::SUPPORTED_ITEMTYPES.
     * @param int    $afterId  Only items with id > this (batching cursor).
     * @param int    $limit    Max items to return (0 = no limit).
     */
    private static function getSyncableItems(string $itemtype, int $afterId = 0, int $limit = 0): array
    {
        global $DB;

        if (!isset(self::SUPPORTED_ITEMTYPES[$itemtype])) {
            return [];
        }

        $criteria = [
            'SELECT' => ['id', 'name'],
            'FROM'   => self::SUPPORTED_ITEMTYPES[$itemtype],
            'WHERE'  => [
                'is_deleted' => 0,
                ['id' => ['>', $afterId]],
            ],
            'ORDER'  => 'id ASC',
        ];
        if ($limit > 0) {
            $criteria['LIMIT'] = $limit;
        }

        $items = [];
        foreach ($DB->request($criteria) as $row) {
            $items[] = $row;
        }

        return $items;
    }

    /**
     * Base network hostname to search Defender for, given a GLPI item name.
     *
     * NetworkEquipment-only: switch stacks/clusters are inventoried in GLPI as
     * one row per physical unit (own serial, own position — e.g.
     * "CTN1-SW-01 - Switch 2 - 2"), but the stack has a SINGLE network
     * identity, so Defender only ever reports the base hostname
     * ("CTN1-SW-01"). Strips a trailing " - Switch ..." suffix; names without
     * that pattern (including all Computers) pass through unchanged.
     */
    private static function baseHostname(string $itemtype, string $name): string
    {
        if ($itemtype !== 'NetworkEquipment') {
            return $name;
        }

        $stripped = preg_replace('/\s*-\s*Switch\b.*$/i', '', $name);
        $stripped = $stripped !== null ? trim($stripped) : '';

        return $stripped !== '' ? $stripped : $name;
    }

    /**
     * Defender's machineTags is a JSON array of user-assigned strings
     * (device grouping tags); flatten to a comma-joined string for storage.
     */
    private static function extractTags($value): string
    {
        if (!is_array($value)) {
            return '';
        }
        $tags = array_filter(array_map(static function ($tag): string {
            return self::extractText($tag);
        }, $value), static function (string $tag): bool {
            return $tag !== '';
        });
        return implode(', ', $tags);
    }

    private static function extractText($value): string
    {
        if (is_string($value)) {
            return trim($value);
        }
        if (is_scalar($value)) {
            return (string) $value;
        }
        return '';
    }

    private static function extractDate($value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if ($value instanceof DateTime) {
            return $value->format('Y-m-d H:i:s');
        }
        if (is_int($value)) {
            return date('Y-m-d H:i:s', $value);
        }
        if (is_string($value)) {
            $trimmed = trim($value);
            if ($trimmed === '') {
                return null;
            }
            // Normalize any recognizable date (incl. ISO 8601 like
            // "2021-05-01T12:00:00Z") to a MySQL datetime string.
            $timestamp = strtotime($trimmed);
            return $timestamp !== false ? date('Y-m-d H:i:s', $timestamp) : null;
        }
        return null;
    }

    private static function log(string $message): void
    {
        // Logging must never break the operation being logged: an unwritable
        // log file raises a PHP warning (polluting AJAX JSON output) and, with
        // GLPI's Safe wrappers, a throwable. Suppress both.
        try {
            @Toolbox::logInFile('defendersync', '[DefenderSync] ' . $message . "\n");
        } catch (\Throwable $e) {
            // Swallowed on purpose — see above.
        }
    }
}
