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
