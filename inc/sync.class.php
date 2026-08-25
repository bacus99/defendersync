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
     * Sync every enabled itemtype. Returns the number of items processed.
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
        $batch = (int) ($config['sync_batch_size'] ?? 0);

        $work = [];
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
        $scanned   = 0;
        $processed = 0;
        $matched   = 0;
        $failed    = 0;

        foreach ($work as [$itemtype, $items]) {
            foreach ($items as $item) {
                $scanned++;
                try {
                    $matched += self::syncItem($DB, $api, $itemtype, $item);
                    $processed++;
                } catch (\Throwable $e) {
                    // Best-effort: one item's API error must not abort the run.
                    $failed++;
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

        self::purgeRemediated($DB);

        // Persist the batching cursor/active-itemtype; a no-op reset to the
        // first enabled itemtype when batching is off.
        if ($batch > 0) {
            [$activeItemtype, $activeItems] = $work[0];
            $passDone  = count($activeItems) < $batch;
            $newCursor = $passDone ? 0 : (int) (end($activeItems)['id'] ?? 0);
            $newActive = $passDone ? self::nextItemtype($itemtypes, $activeItemtype) : $activeItemtype;
            self::saveCursor($newActive, $newCursor);

            self::log(sprintf(
                'Cron run finished (%s): %d item(s) scanned, %d matched a Defender machine, %d failed.%s',
                $activeItemtype,
                $scanned,
                $matched,
                $failed,
                $passDone
                    ? sprintf(' Batch of %d; full pass complete, next run continues with %s.', $batch, $newActive)
                    : sprintf(' Batch of %d; next run resumes after #%d.', $batch, $newCursor)
            ));
        } else {
            self::saveCursor($itemtypes[0], 0);
            self::log(sprintf(
                'Cron run finished: %d item(s) scanned across %s, %d matched a Defender machine, %d failed.',
                $scanned,
                implode(', ', $itemtypes),
                $matched,
                $failed
            ));
        }

        return $processed;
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
     * Persist the batching cursor and which itemtype it refers to.
     */
    private static function saveCursor(string $itemtype, int $cursor): void
    {
        global $DB;

        $DB->update('glpi_plugin_defendersync_configs', [
            'sync_active_itemtype' => $itemtype,
            'sync_cursor'          => $cursor,
        ], ['id' => 1]);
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
        $purged = (int) $DB->affectedRows();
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
     * @throws RuntimeException when the plugin is unconfigured, the itemtype
     *                          isn't supported, or the item does not exist.
     */
    public static function syncOne(string $itemtype, int $itemsId): int
    {
        global $DB;

        if (!isset(self::SUPPORTED_ITEMTYPES[$itemtype])) {
            throw new RuntimeException(sprintf(__('Unsupported itemtype: %s', 'defendersync'), $itemtype));
        }

        $api = self::buildApi();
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
        return self::syncItem($DB, $api, $itemtype, $item);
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
     * Sync one item (Computer or NetworkEquipment row). Returns the number of
     * Defender machines matched/synced for it (0 when no machine matched the
     * hostname).
     */
    private static function syncItem($DB, PluginDefendersyncDefenderapi $api, string $itemtype, array $item): int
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
            self::markUnmatched($DB, $itemtype, $itemsId);
            return 0;
        }

        // Drop the unmatched placeholder and any machine rows whose Defender id
        // no longer matches (renamed host, stale match) in one shot.
        $DB->delete('glpi_plugin_defendersync_assets', [
            'itemtype' => $itemtype,
            'items_id' => $itemsId,
            'NOT'      => ['defender_machine_id' => array_map('strval', $machineIds)],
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
        // (kept as history, never deleted).
        self::sweepRemediated($DB, $itemtype, $itemsId, array_keys($seenItems));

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
