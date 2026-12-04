<?php

/**
 * Public read API for other plugins (impact360's Computer Dashboard, Impact Map,
 * Application Health board) to consume this item's Defender exposure.
 *
 * Mirrors the Lifecycle precedent: a small static provider read from the local
 * cache tables only — never calls the Defender API. Consumers guard with
 * class_exists('PluginDefendersyncExposure') (legacy class naming, no namespace).
 *
 * forComputer() is kept as a stable Computer-only signature for existing
 * consumers; forItem() is the generalized entry point (Computer or
 * NetworkEquipment — see PluginDefendersyncSync::SUPPORTED_ITEMTYPES).
 *
 * IMPORTANT contract: both return
 *   - null  → the item has NO Defender match (never synced / no machine).
 *             This is distinct from a matched-but-clean host and MUST NOT be
 *             shown as "secure" — it's "unknown" (grey). (The ServiceNow
 *             unmatched-CI trap.)
 *   - array → the item IS matched; counts may all be zero (genuinely clean).
 *
 * Additive keys on every array (since 1.3.0, merged from sourceHealth(), which
 * uses the plugin's own 12 h stuck window and runMaxAge(); existing keys are
 * never overwritten): synced_at = finish time of the last
 * successful cron sync (GLPI-side, not the Defender timestamp; null = none
 * recorded), stale = true when that sync is older than the staleness window,
 * missing, or the runs table is unreadable, state = the run-health state
 * (fresh, stale, failing, interrupted, never, unknown). A null answer carries
 * none of them: read sourceHealth() for the source-level equivalent.
 * Consumers read the new keys behind isset().
 *
 * AI agent inventory (since 1.4.0, additive): agentsForComputer(),
 * agentSourceHealth() and agentStatusLevel() read the agent cache filled by
 * the separate AgentSync job (run job agent_sync). Same null = unknown
 * contract; counts only, no names, accounts or commands.
 */
class PluginDefendersyncExposure
{
    /**
     * Aggregated exposure for a GLPI computer. Kept as a stable public
     * signature for existing consumers (impact360) — delegates to forItem().
     *
     * @return array{risk_score:string,exposure_level:string,critical:int,high:int,medium:int,low:int,exploits:int,last_seen:?string,match_status:string}|null
     */
    public static function forComputer(int $computerId): ?array
    {
        return self::forItem('Computer', $computerId);
    }

    /**
     * Aggregated exposure for any synced itemtype (Computer or
     * NetworkEquipment — see PluginDefendersyncSync::SUPPORTED_ITEMTYPES).
     *
     * Return semantics (three distinct states — the ServiceNow unmatched-CI trap):
     *   - null                          → the sync has NEVER assessed this item
     *   - ['match_status'=>'unmatched'] → checked (see the sync log/date), but no
     *                                     Defender machine matches the hostname
     *   - ['match_status'=>'matched'|'ambiguous'] → real exposure; counts may be
     *                                     all-zero (genuinely clean)
     *
     * risk_score / exposure_level are Defender enum strings
     * (None/Informational/Low/Medium/High) — the worst across matched machines.
     *
     * @return array{risk_score:string,exposure_level:string,critical:int,high:int,medium:int,low:int,exploits:int,last_seen:?string,match_status:string}|null
     */
    public static function forItem(string $itemtype, int $itemsId): ?array
    {
        global $DB;

        if ($itemsId <= 0 || !$DB->tableExists('glpi_plugin_defendersync_assets')) {
            return null;
        }

        $out = [
            'risk_score'     => '',
            'exposure_level' => '',
            'critical'       => 0,
            'high'           => 0,
            'medium'         => 0,
            'low'            => 0,
            'exploits'       => 0,
            'last_seen'      => null,
            'match_status'   => 'matched',
        ];

        $sawRow  = false;
        $sawReal = false;
        foreach ($DB->request([
            'FROM'  => 'glpi_plugin_defendersync_assets',
            'WHERE' => ['itemtype' => $itemtype, 'items_id' => $itemsId],
        ]) as $a) {
            $sawRow = true;

            // Placeholder row (defender_machine_id = '') records an unmatched check.
            if (trim((string) ($a['defender_machine_id'] ?? '')) === '') {
                continue;
            }
            $sawReal = true;

            if (($a['match_status'] ?? 'matched') === 'ambiguous') {
                $out['match_status'] = 'ambiguous';
            }

            $out['critical'] += (int) ($a['critical_count'] ?? 0);
            $out['high']     += (int) ($a['high_count'] ?? 0);
            $out['medium']   += (int) ($a['medium_count'] ?? 0);
            $out['low']      += (int) ($a['low_count'] ?? 0);
            $out['exploits'] += (int) ($a['exploits_count'] ?? 0);
            $out['risk_score']     = self::worstEnum($out['risk_score'], trim((string) ($a['risk_score'] ?? '')));
            $out['exposure_level'] = self::worstEnum($out['exposure_level'], trim((string) ($a['exposure_level'] ?? '')));

            $seen = $a['last_seen'] ?? null;
            if (!empty($seen) && ($out['last_seen'] === null || $seen > $out['last_seen'])) {
                $out['last_seen'] = $seen;
            }
        }

        if (!$sawRow) {
            return null;                         // never assessed
        }
        if (!$sawReal) {
            $out['match_status'] = 'unmatched';  // checked, no Defender match
        }

        // Additive keys synced_at / stale / state ("+" keeps every existing key).
        // Built from sourceHealth() (this plugin's own stuck window), not from
        // Runhealth::decorate(), which hard-codes the template's 3 h one.
        return $out + self::sourceHealth();
    }

    /**
     * Source-level health of the cron sync, independent of any item: the
     * synced_at / stale / state keys documented on the class. Consumers use it
     * for items whose forItem() answer is null ("never checked"), where there
     * is no array to carry the keys. Read from the runs table only, never
     * throws, never calls the Defender API.
     *
     * @return array{synced_at:?string,stale:bool,state:string}
     */
    public static function sourceHealth(): array
    {
        // Built from staleness() with THIS plugin's 12 h RUN_STUCK_AFTER and
        // runMaxAge(), not from Runhealth::exposure() / decorate(): they hard-code
        // the template's 3 h stuck window, so a legitimately long cron pass (up to
        // 12 h, see RUN_STUCK_AFTER) would read as "interrupted" to consumers
        // while the banner and the guards call it healthy. The mapping below is
        // Runhealth::exposure()'s, with the plugin's own arguments (same as
        // nexposesync's sourceHealth()).
        $st = PluginDefendersyncRunhealth::staleness(
            PluginDefendersyncSync::RUN_JOB,
            PluginDefendersyncSync::runMaxAge(),
            PluginDefendersyncSync::RUN_STUCK_AFTER,
            true
        );
        return [
            'synced_at' => $st['last_success_at'],
            'stale'     => $st['last_success_at'] === null || in_array($st['state'], ['unknown', 'never', 'stale'], true),
            'state'     => $st['state'],
        ];
    }

    /**
     * Convenience status classifier shared by consumers that want the same
     * green/amber/red/grey semantics as the Security dashboard tile:
     *   'crit'    → critical or exploitable present
     *   'warn'    → high present (no critical/exploit)
     *   'ok'      → matched, no critical/high
     *   'unknown' → no Defender match (null)
     *
     * @param array{critical:int,high:int,exploits:int}|null $exposure
     */
    public static function statusLevel(?array $exposure): string
    {
        if ($exposure === null || ($exposure['match_status'] ?? 'matched') === 'unmatched') {
            return 'unknown';
        }
        if ((int) $exposure['critical'] > 0 || (int) $exposure['exploits'] > 0) {
            return 'crit';
        }
        if ((int) $exposure['high'] > 0) {
            return 'warn';
        }
        return 'ok';
    }

    // ------------------------------------------------------------------
    // AI agent inventory (1.4.0, additive: nothing above is changed)
    // ------------------------------------------------------------------

    /**
     * Local AI agents of a GLPI computer, from the agent inventory cache
     * (glpi_plugin_defendersync_agents, filled by PluginDefendersyncAgentsync).
     * Never calls Microsoft Graph. Counts plus a short sorted vendor list
     * (max 10), over PRESENT agents (status active / blocked): no agent name,
     * account, device name, command or endpoint is exposed.
     * SECURITY: `vendors` holds untrusted, endpoint-reported text (a crafted
     * local agent manifest controls it). Consumers MUST HTML-escape every
     * entry (htmlescape() / htmlspecialchars()) before printing it.
     *
     * Return semantics (same "unknown is not clean" contract as forItem()):
     *   - null  → unknown: the item id is invalid, the agent table is missing,
     *             or the computer has no agent row at all AND either the agent
     *             sync has never succeeded or the computer is not matched to a
     *             Defender machine (no real assets row). Never show it as "no
     *             AI agent".
     *   - array → counts, possibly all zero (an onboarded computer on which
     *             Defender reported no local AI agent). risk_level is the
     *             DefenderSync local heuristic (none/low/medium/high), not
     *             Microsoft's risk level.
     * Every array also carries synced_at / stale / state from
     * agentSourceHealth() (agent_sync job; existing keys win). A database
     * error answers null (unknown).
     *
     * @return array{agents:int,auto_approve:int,untrusted_process:int,risky:int,mcp_servers:int,mcp_secrets:int,mcp_insecure:int,risk_level:string,vendors:list<string>,last_reported:?string,synced_at:?string,stale:bool,state:string}|null
     */
    public static function agentsForComputer(int $computerId): ?array
    {
        global $DB;

        if ($computerId <= 0) {
            return null;
        }

        try {
            if (!$DB->tableExists('glpi_plugin_defendersync_agents')) {
                return null;
            }

            $present = PluginDefendersyncAgent::PRESENT_STATUSES;
            $scores  = PluginDefendersyncAgent::RISK_SCORES;

            $out = [
                'agents'            => 0,
                'auto_approve'      => 0,
                'untrusted_process' => 0,
                'risky'             => 0,
                'mcp_servers'       => 0,
                'mcp_secrets'       => 0,
                'mcp_insecure'      => 0,
                'risk_level'        => 'none',
                'vendors'           => [],
                'last_reported'     => null,
            ];

            $sawRow  = false;
            $worst   = -1;
            $vendors = [];
            foreach ($DB->request([
                'SELECT' => [
                    'status', 'vendor', 'auto_approve', 'untrusted_process', 'mcp_count',
                    'mcp_secret_count', 'mcp_insecure_count', 'risk_level', 'last_reported',
                ],
                'FROM'   => 'glpi_plugin_defendersync_agents',
                'WHERE'  => ['computers_id' => $computerId],
            ]) as $a) {
                $sawRow = true;
                if (!in_array((string) ($a['status'] ?? ''), $present, true)) {
                    continue;                    // gone (uninstalled / deleted / absent): history only
                }

                $auto      = (int) ($a['auto_approve'] ?? 0) === 1;
                $untrusted = (int) ($a['untrusted_process'] ?? 0) === 1;

                $out['agents']++;
                $out['auto_approve']      += $auto ? 1 : 0;
                $out['untrusted_process'] += $untrusted ? 1 : 0;
                $out['risky']             += ($auto && $untrusted) ? 1 : 0;
                $out['mcp_servers']       += (int) ($a['mcp_count'] ?? 0);
                $out['mcp_secrets']       += (int) ($a['mcp_secret_count'] ?? 0);
                $out['mcp_insecure']      += (int) ($a['mcp_insecure_count'] ?? 0);

                $level = strtolower(trim((string) ($a['risk_level'] ?? '')));
                if (isset($scores[$level]) && (int) $scores[$level] > $worst) {
                    $worst = (int) $scores[$level];
                    $out['risk_level'] = $level;
                }

                $vendor = trim((string) ($a['vendor'] ?? ''));
                if ($vendor !== '') {
                    $vendors[$vendor] = true;
                }

                $reported = $a['last_reported'] ?? null;
                if (!empty($reported) && ($out['last_reported'] === null || (string) $reported > $out['last_reported'])) {
                    $out['last_reported'] = (string) $reported;
                }
            }

            if (!$sawRow && (!PluginDefendersyncAgentsync::hasEverSucceeded() || !self::hasRealAssetRow($computerId))) {
                return null;                     // unknown, not "no AI agent"
            }

            $names = array_map('strval', array_keys($vendors));
            sort($names, SORT_NATURAL | SORT_FLAG_CASE);
            $out['vendors'] = array_slice($names, 0, 10);
        } catch (\Throwable $e) {
            return null;
        }

        return $out + self::agentSourceHealth();
    }

    /**
     * Source-level health of the AI agent sync (job agent_sync), the
     * synced_at / stale / state keys of agentsForComputer(): same mapping as
     * sourceHealth(), with the agent job's own window and 3 h stuck window
     * (never Runhealth::exposure() / decorate()). Never throws: an unreadable
     * state answers unknown / stale.
     *
     * @return array{synced_at:?string,stale:bool,state:string}
     */
    public static function agentSourceHealth(): array
    {
        try {
            $st = PluginDefendersyncRunhealth::staleness(
                PluginDefendersyncAgentsync::RUN_JOB,
                PluginDefendersyncAgentsync::runMaxAge(),
                PluginDefendersyncAgentsync::RUN_STUCK_AFTER,
                true
            );
        } catch (\Throwable $e) {
            return ['synced_at' => null, 'stale' => true, 'state' => 'unknown'];
        }
        return [
            'synced_at' => $st['last_success_at'],
            'stale'     => $st['last_success_at'] === null || in_array($st['state'], ['unknown', 'never', 'stale'], true),
            'state'     => $st['state'],
        ];
    }

    /**
     * Green/amber/red/grey classifier for agentsForComputer():
     *   'unknown' → null (unknown, never "clean")
     *   'crit'    → worst local risk is high
     *   'warn'    → worst local risk is medium
     *   'ok'      → low, none, or no present agent
     */
    public static function agentStatusLevel(?array $agents): string
    {
        if ($agents === null) {
            return 'unknown';
        }
        $level = strtolower((string) ($agents['risk_level'] ?? 'none'));
        if ($level === 'high') {
            return 'crit';
        }
        if ($level === 'medium') {
            return 'warn';
        }
        return 'ok';
    }

    /** True when the findings sync matched this computer to a real Defender machine (assets row with a machine id). */
    private static function hasRealAssetRow(int $computerId): bool
    {
        global $DB;

        if (!$DB->tableExists('glpi_plugin_defendersync_assets')) {
            return false;
        }
        foreach ($DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_assets',
            'WHERE'  => [
                'itemtype' => 'Computer',
                'items_id' => $computerId,
                'NOT'      => ['defender_machine_id' => ''],
            ],
            'LIMIT'  => 1,
        ]) as $row) {
            return true;
        }
        return false;
    }

    /**
     * Keep the worse of two Defender enum strings
     * (None < Informational < Low < Medium < High).
     */
    private static function worstEnum(string $current, string $candidate): string
    {
        $rank = ['none' => 0, 'informational' => 1, 'low' => 2, 'medium' => 3, 'high' => 4];
        $rc = $rank[strtolower($current)] ?? -1;
        $rn = $rank[strtolower($candidate)] ?? -1;
        return $rn > $rc ? $candidate : $current;
    }
}
