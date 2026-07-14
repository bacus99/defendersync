<?php

/**
 * Cron-driven Defender findings sync.
 *
 * The sync is intentionally best-effort and never called from page rendering.
 * It runs as a GLPI automatic action via cronSync() and stores cached machine
 * and finding data locally so the Defender API is queried only from the cron
 * path.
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
     * Per-run memo of Defender vuln id (CVE) → catalog row id (the catalog
     * table itself persists across runs; this only avoids repeated SELECTs).
     * @var array<string,int>
     */
    private static array $vulnCache = [];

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
     */
    public static function cronSync(CronTask $task): int
    {
        $volume = self::run();
        $task->addVolume($volume);
        return $volume > 0 ? 1 : 0;
    }

    /**
     * Sync all computers. Returns the number of computers processed.
     */
    public static function run(): int
    {
        global $DB;

        // Unconditional start marker: if this line never appears in the log, the
        // GLPI scheduler is not invoking cronSync() at all (cron mode / setup),
        // as opposed to running but finding nothing to sync.
        self::log('Cron run started.');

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

        // Batching: with a batch size set, resume after the stored cursor and
        // wrap around once a full pass over the fleet completes.
        $batch  = (int) ($config['sync_batch_size'] ?? 0);
        $cursor = ($batch > 0) ? (int) ($config['sync_cursor'] ?? 0) : 0;

        $computers = self::getComputers($cursor, $batch);
        if (empty($computers) && $cursor > 0) {
            // End of the fleet reached on the previous run — wrap to the start.
            $cursor    = 0;
            $computers = self::getComputers(0, $batch);
        }
        if (empty($computers)) {
            self::log('DefenderSync cron found no computers to sync.');
            self::saveCursor(0);
            return 0;
        }

        self::$vulnCache = [];
        $processed = 0;
        $matched   = 0;
        $failed    = 0;
        foreach ($computers as $computer) {
            try {
                $matched += self::syncComputer($DB, $api, $computer);
                $processed++;
            } catch (\Throwable $e) {
                // Best-effort: one computer's API error must not abort the run.
                $failed++;
                self::log(sprintf(
                    'Sync failed for computer %s (#%d): %s',
                    trim((string) ($computer['name'] ?? '')) ?: '(unnamed)',
                    (int) ($computer['id'] ?? 0),
                    self::trimError($e->getMessage())
                ));
            }
        }

        // ── Retention: purge remediated history older than RETENTION_DAYS ──
        $cutoff = date('Y-m-d H:i:s', time() - self::RETENTION_DAYS * DAY_TIMESTAMP);
        $DB->delete('glpi_plugin_defendersync_vulnerabilities_items', [
            'status' => 'remediated',
            ['last_seen' => ['<', $cutoff]],
        ]);
        $purged = (int) $DB->affectedRows();
        if ($purged > 0) {
            self::log(sprintf('Purged %d remediated finding(s) older than %d days.', $purged, self::RETENTION_DAYS));
        }

        // Persist the cursor: mid-pass → last processed id; pass complete → 0.
        $lastComputer = end($computers);
        $newCursor    = ($batch > 0 && count($computers) === $batch)
            ? (int) ($lastComputer['id'] ?? 0)
            : 0;
        self::saveCursor($newCursor);

        self::log(sprintf(
            'Cron run finished: %d computers scanned, %d matched a Defender machine, %d failed.%s',
            count($computers),
            $matched,
            $failed,
            $batch > 0
                ? ($newCursor > 0
                    ? sprintf(' Batch of %d; next run resumes after computer #%d.', $batch, $newCursor)
                    : sprintf(' Batch of %d; full pass complete, next run restarts from the top.', $batch))
                : ''
        ));

        return $processed;
    }

    /**
     * Persist the batching cursor (last processed computers_id; 0 = pass done).
     */
    private static function saveCursor(int $cursor): void
    {
        global $DB;

        $DB->update('glpi_plugin_defendersync_configs', ['sync_cursor' => $cursor], ['id' => 1]);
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
     * On-demand sync of a single computer (the "Sync now" button on the
     * Computer › Defender Security tab). Same code path as the cron, scoped to
     * one host. Returns the number of Defender machines matched/synced.
     *
     * @throws RuntimeException when the plugin is unconfigured or the computer
     *                          does not exist.
     */
    public static function syncOne(int $computerId): int
    {
        global $DB;

        $api = self::buildApi();
        if ($api === null) {
            throw new RuntimeException(__('DefenderSync is not configured', 'defendersync'));
        }

        $computer = $DB->request([
            'SELECT' => ['id', 'name'],
            'FROM'   => 'glpi_computers',
            'WHERE'  => ['id' => $computerId],
            'LIMIT'  => 1,
        ])->current();

        if (!$computer) {
            throw new RuntimeException(__('Computer not found', 'defendersync'));
        }

        self::log('Manual sync requested for computer ' . ($computer['name'] ?? ('#' . $computerId)) . '.');
        return self::syncComputer($DB, $api, $computer);
    }

    /**
     * Build the API client from the stored config, or null when unconfigured.
     */
    private static function buildApi(): ?PluginDefendersyncDefenderapi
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
            (bool) ($config['ssl_verify'] ?? true)
        );
    }

    /**
     * Sync one computer. Returns the number of Defender machines matched/synced
     * for it (0 when no machine matched the hostname).
     */
    private static function syncComputer($DB, PluginDefendersyncDefenderapi $api, array $computer): int
    {
        $computerId = (int) ($computer['id'] ?? 0);
        $computerName = trim((string) ($computer['name'] ?? ''));

        if ($computerId <= 0 || $computerName === '') {
            return 0;
        }

        $machineIds = $api->findMachineIdsByHostname($computerName);
        if (empty($machineIds)) {
            self::log('No Defender machine found for computer ' . $computerName . '.');
            // Record the miss so the UI can say "checked, no match" (with a
            // date) instead of being indistinguishable from "never synced".
            self::markUnmatched($DB, $computerId);
            return 0;
        }

        // Drop the unmatched placeholder and any machine rows whose Defender id
        // no longer matches (renamed host, stale match) in one shot.
        $DB->delete('glpi_plugin_defendersync_assets', [
            'computers_id' => $computerId,
            'NOT'          => ['defender_machine_id' => array_map('strval', $machineIds)],
        ]);

        // Multiple Defender machines for one hostname → flag every row ambiguous.
        $matchStatus = count($machineIds) > 1 ? 'ambiguous' : 'matched';

        $seenItems = [];
        foreach ($machineIds as $machineId) {
            $machineData = $api->getMachine($machineId);
            $vulns = $api->getMachineVulnerabilities($machineId);

            // Detection proof (which installed software triggers each CVE).
            // Optional: needs Vulnerability.Read.All; null = lookup failed.
            $proofByCve = self::fetchEvidence($api, $machineId);

            self::upsertAsset($DB, $computerId, $machineId, $machineData, $vulns, $matchStatus);

            foreach ($vulns as $vuln) {
                if (!is_array($vuln)) {
                    continue;
                }
                $itemId = self::upsertFinding($DB, $computerId, $vuln, $proofByCve);
                if ($itemId > 0) {
                    $seenItems[$itemId] = true;
                }
            }
        }

        // Findings present on an earlier sync but absent now → remediated
        // (kept as history, never deleted).
        self::sweepRemediated($DB, $computerId, array_keys($seenItems));

        self::log(sprintf(
            'Synced computer %s: %d machine(s), %d finding(s).',
            $computerName,
            count($machineIds),
            count($seenItems)
        ));

        return count($machineIds);
    }

    private static function upsertAsset($DB, int $computerId, string $machineId, array $machineData, array $vulns, string $matchStatus = 'matched'): int
    {
        // Defender machine detail: riskScore and exposureLevel are enum strings
        // (None/Informational/Low/Medium/High); lastSeen is an ISO timestamp.
        // Severity counts are NOT on the machine object — derive them from the
        // findings list.
        $riskScore     = self::extractText($machineData['riskScore'] ?? '');
        $exposureLevel = self::extractText($machineData['exposureLevel'] ?? '');
        $lastSeen      = self::extractDate($machineData['lastSeen'] ?? null);
        $counts        = self::countBySeverity($vulns);

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_assets',
            'WHERE'  => ['computers_id' => $computerId, 'defender_machine_id' => $machineId],
            'LIMIT'  => 1,
        ])->current();

        if (!empty($existing['id'])) {
            $DB->update('glpi_plugin_defendersync_assets', [
                'risk_score'     => mb_substr($riskScore, 0, 32),
                'exposure_level' => mb_substr($exposureLevel, 0, 32),
                'critical_count' => $counts['critical'],
                'high_count'     => $counts['high'],
                'medium_count'   => $counts['medium'],
                'low_count'      => $counts['low'],
                'exploits_count' => $counts['exploits'],
                'last_seen'      => $lastSeen,
                'match_status'   => $matchStatus,
            ], ['id' => (int) $existing['id']]);
            return (int) $existing['id'];
        }

        $insertId = $DB->insert('glpi_plugin_defendersync_assets', [
            'computers_id'        => $computerId,
            'defender_machine_id' => mb_substr($machineId, 0, 64),
            'risk_score'          => mb_substr($riskScore, 0, 32),
            'exposure_level'      => mb_substr($exposureLevel, 0, 32),
            'critical_count'      => $counts['critical'],
            'high_count'          => $counts['high'],
            'medium_count'        => $counts['medium'],
            'low_count'           => $counts['low'],
            'exploits_count'      => $counts['exploits'],
            'last_seen'           => $lastSeen,
            'match_status'        => $matchStatus,
        ]);

        return (int) $insertId;
    }

    /**
     * Record an unmatched sync attempt: replace this computer's machine rows
     * with a single placeholder (defender_machine_id = '', match_status =
     * 'unmatched'). date_sync auto-updates, so the UI can show WHEN the miss
     * was last checked. Findings history rows are left untouched.
     */
    private static function markUnmatched($DB, int $computerId): void
    {
        $DB->delete('glpi_plugin_defendersync_assets', [
            'computers_id' => $computerId,
            'NOT'          => ['defender_machine_id' => ''],
        ]);

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_assets',
            'WHERE'  => ['computers_id' => $computerId, 'defender_machine_id' => ''],
            'LIMIT'  => 1,
        ])->current();

        $zeros = [
            'risk_score'     => '',
            'exposure_level' => '',
            'critical_count' => 0,
            'high_count'     => 0,
            'medium_count'   => 0,
            'low_count'      => 0,
            'exploits_count' => 0,
            'last_seen'      => null,
            'match_status'   => 'unmatched',
        ];

        if (!empty($existing['id'])) {
            $DB->update('glpi_plugin_defendersync_assets', $zeros, ['id' => (int) $existing['id']]);
        } else {
            $DB->insert('glpi_plugin_defendersync_assets', $zeros + [
                'computers_id'        => $computerId,
                'defender_machine_id' => '',
            ]);
        }
    }

    /**
     * Upsert the "Vulnerable Item" (N-N row) for one finding on one computer.
     * Returns the item row id (0 when the finding carries no vuln id).
     *
     * Reappearing findings flip back to `vulnerable` and refresh last_seen;
     * first_seen is set once and never touched again.
     *
     * @param array<string,string>|null $proofByCve CVE → evidence text; null
     *        when the evidence lookup failed (existing proof left unchanged).
     */
    private static function upsertFinding($DB, int $computerId, array $vuln, ?array $proofByCve = null): int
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
                'computers_id'                           => $computerId,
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
            'computers_id'                           => $computerId,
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
            $lines = [];
            foreach ($api->getMachineVulnerabilityEvidence($machineId) as $entry) {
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
            return $out;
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
     * Flip this computer's findings that were NOT seen in the current sync from
     * `vulnerable` to `remediated`. History rows are never deleted.
     *
     * @param int[] $seenItemIds N-N row ids touched by this sync
     */
    private static function sweepRemediated($DB, int $computerId, array $seenItemIds): void
    {
        $where = [
            'computers_id' => $computerId,
            'status'       => 'vulnerable',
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
     * Computers to sync, id-ordered so the batching cursor is stable.
     *
     * @param int $afterId Only computers with id > this (batching cursor).
     * @param int $limit   Max computers to return (0 = no limit).
     */
    private static function getComputers(int $afterId = 0, int $limit = 0): array
    {
        global $DB;

        $criteria = [
            'SELECT' => ['id', 'name'],
            'FROM'   => 'glpi_computers',
            'WHERE'  => [
                'is_deleted' => 0,
                ['id' => ['>', $afterId]],
            ],
            'ORDER'  => 'id ASC',
        ];
        if ($limit > 0) {
            $criteria['LIMIT'] = $limit;
        }

        $computers = [];
        foreach ($DB->request($criteria) as $row) {
            $computers[] = $row;
        }

        return $computers;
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
