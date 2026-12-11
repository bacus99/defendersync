<?php

/**
 * Defender Security tab — a view of the Defender findings that the cron sync
 * cached locally for this item. Shown on every itemtype the sync supports
 * (PluginDefendersyncSync::SUPPORTED_ITEMTYPES — Computer and
 * NetworkEquipment), registered in setup.php via:
 *   Plugin::registerClass('PluginDefendersyncSecurity', ['addtabon' => [...]]);
 *
 * Reads only the local cache tables (glpi_plugin_defendersync_assets /
 * _vulnerabilities*); it never calls the Defender API from a page render.
 *
 * Gated by the plugin's own READ right (PluginDefendersyncProfile::RIGHT_SECURITY).
 */
class PluginDefendersyncSecurity extends CommonGLPI
{
    /** Same right string declared by PluginDefendersyncProfile. */
    public static $rightname = 'plugin_defendersync_security';

    public static function getTypeName($nb = 0): string
    {
        return _n('Security finding', 'Security findings', $nb, 'defendersync');
    }

    public static function getIcon(): string
    {
        return 'ti ti-shield-check';
    }

    // ------------------------------------------------------------------
    // Tab registration (Computer / NetworkEquipment forms)
    // ------------------------------------------------------------------

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if (!isset(PluginDefendersyncSync::SUPPORTED_ITEMTYPES[$item->getType()]) || $item->isNewItem()) {
            return '';
        }
        if (!Session::haveRight(self::$rightname, READ)) {
            return '';
        }

        // Show the finding count as the tab badge.
        $count = self::countFindings($item->getType(), (int) $item->getID());

        return self::createTabEntry(
            __('Defender Security', 'defendersync'),
            $count,
            $item->getType(),
            self::getIcon()
        );
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0): bool
    {
        if (!isset(PluginDefendersyncSync::SUPPORTED_ITEMTYPES[$item->getType()]) || $item->isNewItem()) {
            return false;
        }
        if (!Session::haveRight(self::$rightname, READ)) {
            return false;
        }

        self::render($item->getType(), (int) $item->getID());
        return true;
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    private static function render(string $itemtype, int $itemsId): void
    {
        $assets   = self::fetchAssets($itemtype, $itemsId);
        $findings = self::fetchFindings($itemtype, $itemsId);

        // Placeholder row (defender_machine_id = '') = "checked, no Defender
        // match"; real rows carry the actual exposure.
        $real = array_values(array_filter($assets, static function ($a): bool {
            return trim((string) ($a['defender_machine_id'] ?? '')) !== '';
        }));
        $placeholder = null;
        foreach ($assets as $a) {
            if (trim((string) ($a['defender_machine_id'] ?? '')) === '') {
                $placeholder = $a;
                break;
            }
        }

        $summary = self::summarize($real);

        echo '<div class="container-fluid mt-2">';

        // Run-health banner (escaped inside the helper): the sync's last
        // successful run is stale, or its latest run failed / was aborted.
        echo PluginDefendersyncSync::runHealthBanner();

        // "Sync now" — explicit on-demand refresh from the Defender API.
        echo '<div class="d-flex justify-content-end mb-2">';
        echo self::syncNowButton($itemtype, $itemsId);
        echo '</div>';

        // ── Never synced ────────────────────────────────────────────────────
        if (empty($assets)) {
            echo '<div class="alert alert-secondary d-flex align-items-center" role="alert">';
            echo '<i class="ti ti-shield-off me-2" style="font-size:1.5rem"></i>';
            echo '<div>' . __('This item has not been assessed by the Defender sync yet.', 'defendersync')
                . '<div class="small text-muted">'
                . __('The daily sync will pick it up, or use Sync now to query the Defender API immediately.', 'defendersync')
                . '</div></div>';
            echo '</div>';
            echo '</div>';
            return;
        }

        // ── Checked, but no Defender match ──────────────────────────────────
        if (empty($real)) {
            $checked = trim((string) ($placeholder['date_sync'] ?? ''));
            echo '<div class="alert alert-warning d-flex align-items-center" role="alert">';
            echo '<i class="ti ti-zoom-question me-2" style="font-size:1.5rem"></i>';
            echo '<div>' . __('No Defender machine matches this item\'s hostname.', 'defendersync')
                . '<div class="small text-muted">'
                . ($checked !== ''
                    ? sprintf(__('Last checked: %s.', 'defendersync'), Html::convDateTime($checked)) . ' '
                    : '')
                . __('The host may not be onboarded to Defender, or is registered under a different name.', 'defendersync')
                . '</div></div>';
            echo '</div>';

            // Historical findings (from when it previously matched), if any.
            if (!empty($findings)) {
                self::renderFindingsTable($findings);
            }
            echo '</div>';
            return;
        }

        // ── Exposure headline (Defender-style banner) ──────────────────────
        [$level, $label, $color, $icon] = self::exposureLevel($summary);

        echo '<div class="card mb-3">';
        echo '<div class="card-body d-flex align-items-center flex-wrap"'
            . ' style="border-left:4px solid ' . $color . '">';
        echo '<i class="ti ' . $icon . ' me-3" style="font-size:2.25rem;color:' . $color . '"></i>';
        echo '<div class="me-4">';
        echo '<div class="h4 mb-0" style="color:' . $color . '">' . htmlspecialchars($label) . '</div>';
        echo '<div class="text-muted small">'
            . sprintf(
                __('%d vulnerabilities across %d Defender machine(s)', 'defendersync'),
                (int) $summary['total'],
                count($real)
            )
            . '</div>';
        echo '</div>';

        // Defender risk score / exposure level tiles (enum strings).
        if (trim((string) $summary['risk_score']) !== '') {
            echo '<div class="me-4 text-center">';
            echo '<div class="h3 mb-0">' . htmlspecialchars((string) $summary['risk_score']) . '</div>';
            echo '<div class="text-muted small text-uppercase">' . __('Risk score', 'defendersync') . '</div>';
            echo '</div>';
        }
        if (trim((string) $summary['exposure_level']) !== '') {
            echo '<div class="me-4 text-center">';
            echo '<div class="h3 mb-0">' . htmlspecialchars((string) $summary['exposure_level']) . '</div>';
            echo '<div class="text-muted small text-uppercase">' . __('Exposure level', 'defendersync') . '</div>';
            echo '</div>';
        }

        // Freshness.
        echo '<div class="ms-auto text-end">' . self::freshness($summary['last_seen']) . '</div>';
        echo '</div>'; // card-body
        echo '</div>'; // card

        // ── Device status (sensor health, onboarding, OS, device value) ────
        self::renderDeviceStatus($summary);

        // ── Vulnerability aging (>45-day critical/high, full/aged drilldown) ─
        self::renderVulnerabilityAging($findings);

        // ── Ambiguous match warning ────────────────────────────────────────
        $ambiguous = array_filter($real, static function ($a): bool {
            return ($a['match_status'] ?? 'matched') === 'ambiguous';
        });
        if (!empty($ambiguous)) {
            echo '<div class="alert alert-warning py-2 mb-3">';
            echo '<i class="ti ti-alert-triangle me-1"></i>';
            echo sprintf(
                __('Ambiguous match: %d Defender machines matched this hostname — counts are aggregated across all of them.', 'defendersync'),
                count($real)
            );
            echo '</div>';
        }

        // ── Severity chips ─────────────────────────────────────────────────
        echo '<div class="mb-3 d-flex flex-wrap gap-2">';
        echo self::chip(__('Critical', 'defendersync'), (int) $summary['critical'], '#d63939');
        echo self::chip(__('High', 'defendersync'), (int) $summary['high'], '#f59f00');
        echo self::chip(__('Medium', 'defendersync'), (int) $summary['medium'], '#f7c948');
        echo self::chip(__('Low', 'defendersync'), (int) $summary['low'], '#74b816');
        echo self::chip(__('Exploitable', 'defendersync'), (int) $summary['exploits'], '#ae3ec9');
        echo '</div>';

        // ── Findings table ─────────────────────────────────────────────────
        if (empty($findings)) {
            echo '<div class="text-muted">' . __('No individual findings recorded.', 'defendersync') . '</div>';
            echo '</div>';
            return;
        }

        self::renderFindingsTable($findings);
        echo '</div>'; // container
    }

    /**
     * The findings table (shared by the matched view and the unmatched-with-
     * history view). Sorts vulnerable → severity → CVSS; dims remediated rows.
     *
     * @param array<int,array<string,mixed>> $findings
     */
    private static function renderFindingsTable(array $findings): void
    {
        self::sortFindings($findings);

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped">';
        echo '<thead><tr>';
        echo '<th>' . __('Severity', 'defendersync') . '</th>';
        echo '<th>' . __('CVSS', 'defendersync') . '</th>';
        echo '<th>' . __('CVE', 'defendersync') . '</th>';
        echo '<th>' . __('Exploit', 'defendersync') . '</th>';
        echo '<th>' . __('Proof', 'defendersync') . '</th>';
        echo '<th>' . __('Status', 'defendersync') . '</th>';
        echo '<th>' . __('Last seen', 'defendersync') . '</th>';
        echo '<th>' . __('Description', 'defendersync') . '</th>';
        echo '</tr></thead><tbody>';

        foreach ($findings as $f) {
            $remediated = ((string) ($f['status'] ?? '')) === 'remediated';

            // Remediated rows stay visible as history but are dimmed.
            echo '<tr' . ($remediated ? ' class="text-muted" style="opacity:.6"' : '') . '>';
            echo '<td>' . self::severityBadge((string) $f['severity']) . '</td>';
            echo '<td>' . htmlspecialchars((string) $f['cvss']) . '</td>';

            // CVE links to the vulnerability page (reverse view: all affected
            // computers) when the user holds the vulnerability-list right;
            // fallback label is the catalog title.
            $cve    = trim((string) $f['cve']) !== '' ? trim((string) $f['cve']) : trim((string) $f['title']);
            $vulnId = (int) ($f['vuln_id'] ?? 0);
            if ($cve === '') {
                echo '<td><span class="text-muted">—</span></td>';
            } elseif ($vulnId > 0 && Session::haveRight(PluginDefendersyncProfile::RIGHT_VULNERABILITY, READ)) {
                echo '<td><a href="'
                    . htmlspecialchars(PluginDefendersyncVulnerability::getFormURLWithID($vulnId))
                    . '">' . htmlspecialchars($cve) . '</a></td>';
            } else {
                echo '<td>' . htmlspecialchars($cve) . '</td>';
            }

            echo '<td>' . ((int) $f['exploitable'] === 1
                ? '<span class="badge bg-purple"><i class="ti ti-bug me-1"></i>' . __('Yes', 'defendersync') . '</span>'
                : '<span class="text-muted">—</span>')
                . '</td>';

            // Detection proof (installed software triggering the CVE + fixing
            // KB) — preview that expands inline to the full stored text.
            echo '<td>' . self::expandable((string) ($f['proof'] ?? ''), 200) . '</td>';

            echo '<td>' . ($remediated
                ? '<span class="badge bg-green-lt">' . __('Remediated', 'defendersync') . '</span>'
                : '<span class="badge bg-red-lt">' . __('Vulnerable', 'defendersync') . '</span>')
                . '</td>';

            $lastSeen = trim((string) ($f['last_seen'] ?? ''));
            echo '<td>' . ($lastSeen !== ''
                ? htmlspecialchars(Html::convDateTime($lastSeen))
                : '<span class="text-muted">—</span>')
                . '</td>';

            // Description links to the MSRC advisory when the id is a CVE —
            // quickest path to the official guidance for a finding.
            $description = trim((string) ($f['description'] ?? ''));
            if ($description !== '') {
                $cveRef = trim((string) $f['cve']);
                $href   = preg_match('/^CVE-\d{4}-\d+$/i', $cveRef)
                    ? 'https://msrc.microsoft.com/update-guide/vulnerability/' . rawurlencode(strtoupper($cveRef))
                    : self::searchUrl($description);
                // Preview expands inline to the full description; the advisory
                // link is kept, shown under the full text.
                $advisoryLink = '<div class="mt-1"><a href="' . htmlspecialchars($href) . '"'
                    . ' target="_blank" rel="noopener noreferrer">'
                    . '<i class="ti ti-external-link me-1"></i>' . __('Advisory', 'defendersync')
                    . '</a></div>';
                echo '<td>' . self::expandable($description, 240, $advisoryLink) . '</td>';
            } else {
                echo '<td><span class="text-muted">—</span></td>';
            }
            echo '</tr>';
        }

        echo '</tbody></table>';
        echo '</div>'; // table-responsive
    }

    // ------------------------------------------------------------------
    // Data access (local cache tables only)
    // ------------------------------------------------------------------

    /** @return array<int,array<string,mixed>> */
    private static function fetchAssets(string $itemtype, int $itemsId): array
    {
        global $DB;

        if ($itemsId <= 0 || !$DB->tableExists('glpi_plugin_defendersync_assets')) {
            return [];
        }

        $rows = [];
        foreach ($DB->request([
            'FROM'  => 'glpi_plugin_defendersync_assets',
            'WHERE' => ['itemtype' => $itemtype, 'items_id' => $itemsId],
        ]) as $row) {
            $rows[] = $row;
        }
        return $rows;
    }

    /**
     * Findings for an item: N-N rows joined to the vulnerability catalog.
     *
     * @return array<int,array<string,mixed>>
     */
    private static function fetchFindings(string $itemtype, int $itemsId): array
    {
        global $DB;

        if ($itemsId <= 0
            || !$DB->tableExists('glpi_plugin_defendersync_vulnerabilities_items')
            || !$DB->tableExists('glpi_plugin_defendersync_vulnerabilities')) {
            return [];
        }

        $rows = [];
        foreach ($DB->request([
            'SELECT' => [
                'v.id AS vuln_id',
                'v.cve', 'v.title', 'v.severity', 'v.cvss', 'v.exploitable',
                'v.description', 'v.published',
                'i.status', 'i.proof', 'i.first_seen', 'i.last_seen',
            ],
            'FROM'       => 'glpi_plugin_defendersync_vulnerabilities_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_defendersync_vulnerabilities AS v' => [
                    'ON' => ['v' => 'id', 'i' => 'plugin_defendersync_vulnerabilities_id'],
                ],
            ],
            'WHERE' => ['i.itemtype' => $itemtype, 'i.items_id' => $itemsId],
        ]) as $row) {
            $rows[] = $row;
        }
        return $rows;
    }

    /**
     * Tab badge: count of currently-vulnerable findings (remediated history
     * rows are kept but don't inflate the badge).
     */
    private static function countFindings(string $itemtype, int $itemsId): int
    {
        global $DB;

        if ($itemsId <= 0 || !$DB->tableExists('glpi_plugin_defendersync_vulnerabilities_items')) {
            return 0;
        }

        $row = $DB->request([
            'COUNT' => 'cpt',
            'FROM'  => 'glpi_plugin_defendersync_vulnerabilities_items',
            'WHERE' => ['itemtype' => $itemtype, 'items_id' => $itemsId, 'status' => 'vulnerable'],
        ])->current();

        return (int) ($row['cpt'] ?? 0);
    }

    /**
     * Aggregate the per-machine summary rows into one headline set.
     * risk_score / exposure_level keep the WORST value across machines
     * (Defender enum strings, ranked).
     *
     * @param array<int,array<string,mixed>> $assets
     * @return array<string,mixed>
     */
    private static function summarize(array $assets): array
    {
        $summary = [
            'critical'             => 0,
            'high'                 => 0,
            'medium'               => 0,
            'low'                  => 0,
            'exploits'             => 0,
            'risk_score'           => '',
            'exposure_level'       => '',
            'last_seen'            => null,
            'sensor_health_status' => '',
            'onboarding_status'    => '',
            'os_platform'          => '',
            'os_version'           => '',
            'device_value'         => '',
            'agent_version'        => '',
            'machine_tags'         => '',
            'defender_av_status'   => '',
        ];

        foreach ($assets as $a) {
            $summary['critical'] += (int) ($a['critical_count'] ?? 0);
            $summary['high']     += (int) ($a['high_count'] ?? 0);
            $summary['medium']   += (int) ($a['medium_count'] ?? 0);
            $summary['low']      += (int) ($a['low_count'] ?? 0);
            $summary['exploits'] += (int) ($a['exploits_count'] ?? 0);
            $summary['risk_score'] = self::worstEnum(
                $summary['risk_score'],
                trim((string) ($a['risk_score'] ?? ''))
            );
            $summary['exposure_level'] = self::worstEnum(
                $summary['exposure_level'],
                trim((string) ($a['exposure_level'] ?? ''))
            );
            $summary['sensor_health_status'] = self::worstHealth(
                $summary['sensor_health_status'],
                trim((string) ($a['sensor_health_status'] ?? ''))
            );
            $summary['onboarding_status'] = self::worstOnboarding(
                $summary['onboarding_status'],
                trim((string) ($a['onboarding_status'] ?? ''))
            );
            $summary['defender_av_status'] = self::worstAvStatus(
                $summary['defender_av_status'],
                trim((string) ($a['defender_av_status'] ?? ''))
            );
            // Descriptive attributes (not a severity ranking) — first non-empty wins.
            if ($summary['os_platform'] === '') {
                $summary['os_platform'] = trim((string) ($a['os_platform'] ?? ''));
            }
            if ($summary['os_version'] === '') {
                $summary['os_version'] = trim((string) ($a['os_version'] ?? ''));
            }
            if ($summary['device_value'] === '') {
                $summary['device_value'] = trim((string) ($a['device_value'] ?? ''));
            }
            if ($summary['agent_version'] === '') {
                $summary['agent_version'] = trim((string) ($a['agent_version'] ?? ''));
            }
            if ($summary['machine_tags'] === '') {
                $summary['machine_tags'] = trim((string) ($a['machine_tags'] ?? ''));
            }

            $seen = $a['last_seen'] ?? null;
            if (!empty($seen) && ($summary['last_seen'] === null || $seen > $summary['last_seen'])) {
                $summary['last_seen'] = $seen;
            }
        }

        $summary['total'] = $summary['critical'] + $summary['high']
            + $summary['medium'] + $summary['low'];
        return $summary;
    }

    /**
     * Keep the worse of two Defender sensor healthStatus values — a stopped/
     * impaired sensor means findings for that machine may be stale, which is
     * the whole point of surfacing this.
     */
    private static function worstHealth(string $current, string $candidate): string
    {
        $rank = [
            'active'                              => 0,
            'unknown'                              => 1,
            'impairedcommunication'                => 2,
            'nosensordataimpairedcommunication'     => 3,
            'nosensordata'                         => 4,
            'inactive'                             => 5,
        ];
        $rc = $rank[strtolower($current)] ?? -1;
        $rn = $rank[strtolower($candidate)] ?? -1;
        return $rn > $rc ? $candidate : $current;
    }

    /**
     * Keep the worse of two Defender onboardingStatus values.
     */
    private static function worstOnboarding(string $current, string $candidate): string
    {
        $rank = [
            'onboarded'           => 0,
            'canbeonboarded'      => 1,
            'insufficientinfo'    => 2,
            'unsupported'         => 3,
        ];
        $rc = $rank[strtolower($current)] ?? -1;
        $rn = $rank[strtolower($candidate)] ?? -1;
        return $rn > $rc ? $candidate : $current;
    }

    /**
     * Keep the worse of two Defender defenderAvStatus values — an AV that
     * isn't updated/reporting means this machine's protection (not just its
     * telemetry) may be degraded.
     */
    private static function worstAvStatus(string $current, string $candidate): string
    {
        $rank = [
            'updated'       => 0,
            'unknown'       => 1,
            'notsupported'  => 2,
            'notreporting'  => 3,
            'notupdated'    => 4,
            'disabled'      => 5,
        ];
        $rc = $rank[strtolower($current)] ?? -1;
        $rn = $rank[strtolower($candidate)] ?? -1;
        return $rn > $rc ? $candidate : $current;
    }

    /**
     * True when the Defender AV status indicates the machine's antivirus
     * protection may be degraded (not just stale telemetry).
     */
    private static function isAvDegraded(string $avStatus): bool
    {
        return in_array(strtolower($avStatus), ['notupdated', 'disabled', 'notreporting'], true);
    }

    /**
     * True when the sensor health status indicates the machine has stopped
     * (or is struggling to) report to Defender — the cached exposure data for
     * it may be stale.
     */
    private static function isHealthDegraded(string $healthStatus): bool
    {
        return in_array(strtolower($healthStatus), [
            'inactive', 'nosensordata', 'nosensordataimpairedcommunication', 'impairedcommunication',
        ], true);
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

    /**
     * Device Status card: sensor health, onboarding status, OS, device value.
     * A degraded/inactive sensor gets its own warning — the cached exposure
     * data above may be stale for as long as the sensor isn't reporting.
     *
     * @param array<string,mixed> $summary
     */
    private static function renderDeviceStatus(array $summary): void
    {
        $health     = trim((string) $summary['sensor_health_status']);
        $onboarding = trim((string) $summary['onboarding_status']);
        $osPlatform = trim((string) $summary['os_platform']);
        $osVersion  = trim((string) $summary['os_version']);
        $deviceVal  = trim((string) $summary['device_value']);
        $agentVer   = trim((string) $summary['agent_version']);
        $tags       = trim((string) $summary['machine_tags']);
        $avStatus   = trim((string) $summary['defender_av_status']);

        if ($health === '' && $onboarding === '' && $osPlatform === '' && $deviceVal === ''
            && $agentVer === '' && $tags === '' && $avStatus === '') {
            return;
        }

        if ($health !== '' && self::isHealthDegraded($health)) {
            echo '<div class="alert alert-warning py-2 mb-2">';
            echo '<i class="ti ti-plug-connected-x me-1"></i>';
            echo sprintf(
                __('Defender sensor status is "%s" — exposure and findings data below may be stale until it reports again.', 'defendersync'),
                htmlspecialchars(self::healthLabel($health))
            );
            echo '</div>';
        }

        if ($avStatus !== '' && self::isAvDegraded($avStatus)) {
            echo '<div class="alert alert-warning py-2 mb-2">';
            echo '<i class="ti ti-shield-x me-1"></i>';
            echo sprintf(
                __('Defender antivirus status is "%s" on this machine.', 'defendersync'),
                htmlspecialchars(self::avStatusLabel($avStatus))
            );
            echo '</div>';
        }

        echo '<div class="card mb-3">';
        echo '<div class="card-body py-2 d-flex align-items-center flex-wrap gap-4">';

        if ($health !== '') {
            echo self::statTile(__('Sensor health', 'defendersync'), self::healthLabel($health), self::healthColor($health));
        }
        if ($onboarding !== '') {
            echo self::statTile(__('Onboarding status', 'defendersync'), self::onboardingLabel($onboarding), self::onboardingColor($onboarding));
        }
        if ($avStatus !== '') {
            echo self::statTile(__('Defender AV status', 'defendersync'), self::avStatusLabel($avStatus), self::avStatusColor($avStatus));
        }
        if ($agentVer !== '') {
            echo self::statTile(__('Agent version', 'defendersync'), $agentVer, '#495057');
        }
        if ($osPlatform !== '' || $osVersion !== '') {
            echo self::statTile(__('Operating system', 'defendersync'), trim($osPlatform . ' ' . $osVersion), '#495057');
        }
        if ($deviceVal !== '') {
            echo self::statTile(__('Device value', 'defendersync'), $deviceVal, '#495057');
        }
        if ($tags !== '') {
            echo self::statTile(__('Tags', 'defendersync'), $tags, '#495057');
        }

        echo '</div>'; // card-body
        echo '</div>'; // card
    }

    /**
     * Aging drilldown: critical/high findings that have stayed unremediated
     * past 45 days, plus a full/aged count for all open findings — mirrors
     * nexposesync's "Nexpose Information" aging tiles (severity mapping here
     * is critical/high, not critical/severe).
     *
     * @param array<int,array<string,mixed>> $findings
     */
    private static function renderVulnerabilityAging(array $findings): void
    {
        $critical45  = self::countAged($findings, 'critical');
        $high45      = self::countAged($findings, 'high');
        $totalAged45 = self::countAged($findings, null);
        $totalVulns  = count(array_filter($findings, static function ($f): bool {
            return ($f['status'] ?? '') === 'vulnerable';
        }));

        echo '<div class="card mb-3">';
        echo '<div class="card-header py-2">' . __('Vulnerability aging', 'defendersync') . '</div>';
        echo '<div class="card-body py-2 d-flex align-items-start flex-wrap gap-4">';

        echo self::statTile(__('Critical Vul > 45 days', 'defendersync'), (string) $critical45, $critical45 > 0 ? '#d63939' : '#495057');
        echo self::statTile(__('High Vul > 45 days', 'defendersync'), (string) $high45, $high45 > 0 ? '#f59f00' : '#495057');
        echo self::statTile(__('Total (Crit+High) Vul > 45 days', 'defendersync'), (string) ($critical45 + $high45), ($critical45 + $high45) > 0 ? '#d63939' : '#495057');
        echo self::statTile(__('Vul. (Full / >45 days)', 'defendersync'), $totalVulns . ' / ' . $totalAged45, $totalAged45 > 0 ? '#d63939' : '#495057');

        echo '</div>'; // card-body
        echo '</div>'; // card
    }

    /**
     * Count currently-vulnerable findings of a given severity whose
     * vulnerability published date is older than $days — i.e. the CVE has
     * been public for more than 45 days, not merely "detected 45+ days ago
     * on this machine". Pass $severity = null to count across all
     * severities.
     *
     * @param array<int,array<string,mixed>> $findings
     */
    private static function countAged(array $findings, ?string $severity, int $days = 45): int
    {
        $cutoff = time() - $days * DAY_TIMESTAMP;
        $count  = 0;

        foreach ($findings as $f) {
            if (($f['status'] ?? '') !== 'vulnerable') {
                continue;
            }
            if ($severity !== null && strtolower(trim((string) ($f['severity'] ?? ''))) !== $severity) {
                continue;
            }
            $published = trim((string) ($f['published'] ?? ''));
            if ($published === '') {
                continue;
            }
            $ts = strtotime($published);
            if ($ts !== false && $ts <= $cutoff) {
                $count++;
            }
        }

        return $count;
    }

    private static function statTile(string $label, string $value, string $color): string
    {
        return '<div class="text-center">'
            . '<div class="text-muted small text-uppercase">' . htmlspecialchars($label) . '</div>'
            . '<div class="h5 mb-0" style="color:' . $color . '">' . htmlspecialchars($value) . '</div>'
            . '</div>';
    }

    /** Humanize Defender's PascalCase healthStatus enum, e.g. "NoSensorData" → "No sensor data". */
    private static function healthLabel(string $status): string
    {
        return self::humanizeEnum($status);
    }

    private static function healthColor(string $status): string
    {
        return self::isHealthDegraded($status) ? '#d63939' : (strtolower($status) === 'active' ? '#2fb344' : '#6c757d');
    }

    /** Humanize Defender's PascalCase onboardingStatus enum. */
    private static function onboardingLabel(string $status): string
    {
        return self::humanizeEnum($status);
    }

    private static function onboardingColor(string $status): string
    {
        return strtolower($status) === 'onboarded' ? '#2fb344' : '#f59f00';
    }

    /** Humanize Defender's PascalCase defenderAvStatus enum. */
    private static function avStatusLabel(string $status): string
    {
        return self::humanizeEnum($status);
    }

    private static function avStatusColor(string $status): string
    {
        return self::isAvDegraded($status) ? '#d63939' : (strtolower($status) === 'updated' ? '#2fb344' : '#6c757d');
    }

    /** "NoSensorDataImpairedCommunication" → "No sensor data impaired communication". */
    private static function humanizeEnum(string $value): string
    {
        $spaced = preg_replace('/(?<!^)(?=[A-Z])/', ' ', $value) ?? $value;
        return ucfirst(strtolower($spaced));
    }

    // ------------------------------------------------------------------
    // Presentation helpers
    // ------------------------------------------------------------------

    /**
     * Map the summary to an exposure banner: [level, label, color, icon].
     *
     * @param array<string,mixed> $summary
     * @return array{0:string,1:string,2:string,3:string}
     */
    private static function exposureLevel(array $summary): array
    {
        if ((int) $summary['critical'] > 0) {
            return ['critical', __('Critical exposure', 'defendersync'), '#d63939', 'ti-alert-triangle-filled'];
        }
        if ((int) $summary['high'] > 0) {
            return ['high', __('Exposed', 'defendersync'), '#f59f00', 'ti-alert-triangle'];
        }
        if ((int) $summary['medium'] > 0) {
            return ['medium', __('Moderate exposure', 'defendersync'), '#f7c948', 'ti-shield-half'];
        }
        if ((int) $summary['low'] > 0) {
            return ['low', __('Low exposure', 'defendersync'), '#74b816', 'ti-shield-half'];
        }
        return ['clean', __('No known vulnerabilities', 'defendersync'), '#2fb344', 'ti-shield-check'];
    }

    private static function chip(string $label, int $count, string $color): string
    {
        return '<span class="badge d-inline-flex align-items-center" '
            . 'style="background:' . $color . ';color:#fff;font-size:.85rem;padding:.5rem .75rem">'
            . htmlspecialchars($label) . '<span class="ms-2 badge bg-white text-dark">' . $count . '</span>'
            . '</span>';
    }

    /**
     * "Last seen" freshness with a traffic-light color (Defender lastSeen =
     * last time the device reported to the service).
     */
    private static function freshness($lastSeen): string
    {
        if (empty($lastSeen)) {
            return '<span class="text-muted small"><i class="ti ti-clock-off me-1"></i>'
                . __('Never seen', 'defendersync') . '</span>';
        }

        $ts = strtotime((string) $lastSeen);
        if ($ts === false) {
            return '<span class="text-muted small">' . htmlspecialchars((string) $lastSeen) . '</span>';
        }

        $days = (int) floor((time() - $ts) / 86400);
        if ($days <= 7) {
            $color = '#2fb344';
        } elseif ($days <= 30) {
            $color = '#f59f00';
        } else {
            $color = '#d63939';
        }

        $rel = $days <= 0
            ? __('today', 'defendersync')
            : sprintf(_n('%d day ago', '%d days ago', $days, 'defendersync'), $days);

        return '<div class="small text-muted text-uppercase">' . __('Last seen', 'defendersync') . '</div>'
            . '<div style="color:' . $color . '"><i class="ti ti-clock me-1"></i>' . htmlspecialchars($rel) . '</div>'
            . '<div class="small text-muted">' . htmlspecialchars(Html::convDateTime((string) $lastSeen)) . '</div>';
    }

    private static function severityBadge(string $severity): string
    {
        $map = [
            'critical' => '#d63939',
            'high'     => '#f59f00',
            'medium'   => '#f7c948',
            'low'      => '#74b816',
        ];
        $key   = strtolower(trim($severity));
        $color = $map[$key] ?? '#6c757d';
        $text  = $severity !== '' ? $severity : __('Unknown', 'defendersync');

        return '<span class="badge" style="background:' . $color . ';color:#fff">'
            . htmlspecialchars($text) . '</span>';
    }

    /**
     * Sort findings: vulnerable before remediated, then severity desc,
     * then CVSS desc.
     *
     * @param array<int,array<string,mixed>> $findings
     */
    private static function sortFindings(array &$findings): void
    {
        $rank = ['critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1];

        usort($findings, static function ($a, $b) use ($rank): int {
            $va = (($a['status'] ?? '') === 'vulnerable') ? 1 : 0;
            $vb = (($b['status'] ?? '') === 'vulnerable') ? 1 : 0;
            if ($va !== $vb) {
                return $vb <=> $va;
            }
            $ra = $rank[strtolower(trim((string) ($a['severity'] ?? '')))] ?? 0;
            $rb = $rank[strtolower(trim((string) ($b['severity'] ?? '')))] ?? 0;
            if ($ra !== $rb) {
                return $rb <=> $ra;
            }
            return (float) ($b['cvss'] ?? 0) <=> (float) ($a['cvss'] ?? 0);
        });
    }

    private static function truncate(string $text, int $len): string
    {
        return mb_strlen($text) > $len ? mb_substr($text, 0, $len - 1) . '…' : $text;
    }

    /**
     * Cell HTML for a long text (detection proof, description): short text is
     * shown as is; longer text shows a truncated preview that expands inline
     * (native <details>, no JS) to the FULL stored text with line breaks kept.
     * The preview is hidden once open (no duplicated text). Replaces the old
     * hover-only tooltip, which was unreadable for long text.
     *
     * @param string $extraHtml trusted, already-escaped HTML appended below the full text
     */
    public static function expandable(string $text, int $len, string $extraHtml = ''): string
    {
        $text = trim($text);
        if ($text === '') {
            return '<span class="text-muted">—</span>';
        }
        if (mb_strlen($text) <= $len && !str_contains($text, "\n") && $extraHtml === '') {
            return htmlspecialchars($text);
        }

        static $styled = false;
        $style = '';
        if (!$styled) {
            $styled = true;
            $style = '<style>'
                . 'details.nxs-exp[open]>summary .nxs-prev{display:none}'
                . 'details.nxs-exp:not([open])>summary .nxs-less{display:none}'
                . '</style>';
        }

        return $style . '<details class="nxs-exp"><summary style="cursor:pointer">'
            . '<span class="nxs-prev">'
            . htmlspecialchars(self::truncate(str_replace("\n", ' ', $text), $len))
            . '</span>'
            . '<span class="nxs-less text-muted">' . __('Show less', 'defendersync') . '</span>'
            . '</summary>'
            . '<div class="mt-1" style="white-space:pre-wrap;min-width:24rem;max-width:60rem">'
            . htmlspecialchars($text) . '</div>'
            . $extraHtml
            . '</details>';
    }

    /**
     * Google search URL for an exact-phrase query:
     *   https://www.google.com/search?q="<text>"
     */
    private static function searchUrl(string $text): string
    {
        return 'https://www.google.com/search?q=' . rawurlencode('"' . mb_substr($text, 0, 120) . '"');
    }

    /**
     * "Sync now" button + inline JS: POSTs to ajax/syncnow.php (FormData +
     * getAjaxCsrfToken(), same pattern as the model toggle) then reloads the
     * tab so fresh data renders. The sync can take a few seconds per machine
     * (machine detail + findings), hence the spinner state.
     */
    private static function syncNowButton(string $itemtype, int $itemsId): string
    {
        $url     = Plugin::getWebDir('defendersync', true) . '/ajax/syncnow.php';
        $okMsg   = __('Defender sync completed', 'defendersync');
        $noneMsg = __('No Defender machine matched this item', 'defendersync');
        $failMsg = __('Sync failed: ', 'defendersync');
        $label   = __('Sync now', 'defendersync');
        $working = __('Syncing…', 'defendersync');

        $html  = '<button type="button" class="btn btn-sm btn-outline-primary" id="dfs-syncnow">'
            . '<i class="ti ti-refresh me-1"></i>' . htmlspecialchars($label) . '</button>';

        // Html::scriptBlock() adds GLPI's CSP nonce. j.error carries server
        // text (the exception message, which may quote the upstream response
        // body) and glpi_toast_error() renders HTML: escape it first.
        $html .= Html::scriptBlock(
            '(function () {'
            . '  var btn = document.getElementById("dfs-syncnow");'
            . '  if (!btn) { return; }'
            . '  var esc = function (s) { var d = document.createElement("div"); d.textContent = String(s); return d.innerHTML; };'
            . '  btn.addEventListener("click", function () {'
            . '    btn.disabled = true;'
            . '    btn.innerHTML = \'<span class="spinner-border spinner-border-sm me-1"></span>\' + ' . json_encode($working) . ';'
            . '    var fd = new FormData();'
            . '    fd.append("_glpi_csrf_token", getAjaxCsrfToken());'
            . '    fd.append("itemtype", ' . json_encode($itemtype) . ');'
            . '    fd.append("items_id", ' . json_encode((string) $itemsId) . ');'
            . '    fetch(' . json_encode($url) . ', { method: "POST", body: fd, credentials: "same-origin" })'
            // Parse as text first: a PHP fatal/timeout returns an HTML error
            // page, and a bare r.json() would collapse it into the useless
            // catch-all "network" message. Surface the HTTP status + a snippet.
            . '      .then(function (r) { return r.text().then(function (t) {'
            . '        try { return JSON.parse(t); }'
            . '        catch (e) { return { ok: false, error: "HTTP " + r.status + " " + t.replace(/<[^>]*>/g, " ").replace(/\\s+/g, " ").trim().slice(0, 200) }; }'
            . '      }); })'
            . '      .then(function (j) {'
            . '        if (j.ok) {'
            . '          if (j.matched > 0) { glpi_toast_info(' . json_encode($okMsg) . '); } else { glpi_toast_info(' . json_encode($noneMsg) . '); }'
            . '          window.location.reload();'
            . '        } else {'
            . '          glpi_toast_error(' . json_encode($failMsg) . ' + esc(j.error || ""));'
            . '          btn.disabled = false;'
            . '          btn.innerHTML = \'<i class="ti ti-refresh me-1"></i>\' + ' . json_encode($label) . ';'
            . '        }'
            . '      })'
            . '      .catch(function () {'
            . '        glpi_toast_error(' . json_encode($failMsg) . ' + "network");'
            . '        btn.disabled = false;'
            . '        btn.innerHTML = \'<i class="ti ti-refresh me-1"></i>\' + ' . json_encode($label) . ';'
            . '      });'
            . '  });'
            . '})();'
        );

        return $html;
    }
}
