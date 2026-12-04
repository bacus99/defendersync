<?php

/**
 * Computer › AI agents tab (1.4.0) — the local AI agents Defender reported for
 * this computer (AgentsInfo, last 30 days) and their MCP servers, from the
 * local tables written by PluginDefendersyncAgentsync. It never calls an API
 * from a page render. Registered in setup.php via:
 *   Plugin::registerClass('PluginDefendersyncAgenttab', ['addtabon' => ['Computer']]);
 *
 * Agent and MCP text is attacker-influenced (it comes from the endpoint):
 * every value is escaped, including tooltips.
 *
 * Gated by the right `plugin_defendersync_agent` (READ). Ambiguous rows are
 * never linked (computers_id = 0), so they never show here.
 */
class PluginDefendersyncAgenttab extends CommonGLPI
{
    /** Same right string declared by PluginDefendersyncProfile::RIGHT_AGENT. */
    public static $rightname = 'plugin_defendersync_agent';

    public static function getTypeName($nb = 0): string
    {
        return __('AI agents', 'defendersync');
    }

    public static function getIcon(): string
    {
        return 'ti ti-robot';
    }

    // ------------------------------------------------------------------
    // Tab registration (Computer form)
    // ------------------------------------------------------------------

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if (!self::tabAllowed($item)) {
            return '';
        }

        $computersId = (int) $item->getID();
        $present     = self::countPresent($computersId);

        // Job disabled and nothing ever stored for this computer: no tab.
        if ($present === 0 && !PluginDefendersyncAgentsync::isEnabled() && self::countAll($computersId) === 0) {
            return '';
        }

        return self::createTabEntry(
            __('AI agents', 'defendersync'),
            $present,
            'Computer',
            self::getIcon()
        );
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0): bool
    {
        if (!self::tabAllowed($item)) {
            return false;
        }

        self::render((int) $item->getID());
        return true;
    }

    /** Type, new item, right and table checks shared by the two tab hooks. */
    private static function tabAllowed(CommonGLPI $item): bool
    {
        global $DB;

        if ($item->getType() !== 'Computer' || $item->isNewItem()) {
            return false;
        }
        if (!Session::haveRight(self::$rightname, READ)) {
            return false;
        }
        try {
            return (bool) $DB->tableExists('glpi_plugin_defendersync_agents');
        } catch (\Throwable $e) {
            return false;
        }
    }

    // ------------------------------------------------------------------
    // Counts (tab badge)
    // ------------------------------------------------------------------

    /** Present agents (active / blocked) linked to this computer; 0 on error. */
    public static function countPresent(int $computersId): int
    {
        global $DB;

        if ($computersId <= 0) {
            return 0;
        }
        try {
            $row = $DB->request([
                'COUNT' => 'cpt',
                'FROM'  => 'glpi_plugin_defendersync_agents',
                'WHERE' => [
                    'computers_id' => $computersId,
                    'status'       => PluginDefendersyncAgent::PRESENT_STATUSES,
                ],
            ])->current();
            return (int) ($row['cpt'] ?? 0);
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /** Every agent row (any status) linked to this computer; 0 on error. */
    private static function countAll(int $computersId): int
    {
        global $DB;

        if ($computersId <= 0) {
            return 0;
        }
        try {
            $row = $DB->request([
                'COUNT' => 'cpt',
                'FROM'  => 'glpi_plugin_defendersync_agents',
                'WHERE' => ['computers_id' => $computersId],
            ])->current();
            return (int) ($row['cpt'] ?? 0);
        } catch (\Throwable $e) {
            return 0;
        }
    }

    // ------------------------------------------------------------------
    // Rendering (local tables only, never the API)
    // ------------------------------------------------------------------

    private static function render(int $computersId): void
    {
        $agents  = self::fetchAgents($computersId);
        $present = [];
        $gone    = [];
        foreach ($agents as $a) {
            if (in_array((string) ($a['status'] ?? ''), PluginDefendersyncAgent::PRESENT_STATUSES, true)) {
                $present[] = $a;
            } else {
                $gone[] = $a;
            }
        }

        echo '<div class="container-fluid mt-2">';

        // Run-health banner of the AI agent job (escaped inside the helper).
        echo PluginDefendersyncAgentsync::runHealthBanner();

        // ── State A: nothing stored and no successful run yet ───────────────
        if (empty($agents) && !PluginDefendersyncAgentsync::hasEverSucceeded()) {
            $text = PluginDefendersyncAgentsync::isEnabled()
                ? __('The AI agent inventory has not completed a successful run yet.', 'defendersync')
                : __('The AI agent inventory sync is disabled in the DefenderSync configuration.', 'defendersync');
            echo '<div class="alert alert-secondary d-flex align-items-center" role="alert">';
            echo '<i class="ti ti-robot-off me-2" style="font-size:1.5rem"></i>';
            echo '<div>' . self::esc($text) . '</div>';
            echo '</div>';
            echo '</div>'; // container
            return;
        }

        // ── State B: no present agent ────────────────────────────────────────
        if (empty($present)) {
            echo '<div class="alert alert-info d-flex align-items-center" role="alert">';
            echo '<i class="ti ti-robot-off me-2" style="font-size:1.5rem"></i>';
            echo '<div>' . self::esc(__('No local AI agent reported by Defender for this computer in the last 30 days.', 'defendersync'));
            if (!self::isDefenderMatched($computersId)) {
                echo '<div class="small text-muted">'
                    . self::esc(__('This computer is not matched to a Defender device; agent discovery cannot be confirmed (unknown, not clean).', 'defendersync'))
                    . '</div>';
            }
            echo '<div class="small text-muted">'
                . self::esc(__('Local AI agent discovery is documented by Microsoft for Windows client and macOS devices only: Windows Server is not confirmed and Linux is not covered.', 'defendersync'))
                . '</div>';
            echo '</div>';
            echo '</div>';

            self::renderHistory($gone);
            echo '</div>'; // container
            return;
        }

        // ── Summary strip ───────────────────────────────────────────────────
        self::renderSummary($computersId, $present);

        // ── Agents table ────────────────────────────────────────────────────
        self::renderAgentsTable($present);

        // ── MCP table ───────────────────────────────────────────────────────
        self::renderMcpTable($computersId);

        // ── History (gone agents), collapsed ────────────────────────────────
        self::renderHistory($gone);

        echo '</div>'; // container
    }

    /**
     * @param array<int,array<string,mixed>> $present
     */
    private static function renderSummary(int $computersId, array $present): void
    {
        $autoApprove = 0;
        $untrusted   = 0;
        $mcp         = 0;
        $secrets     = 0;
        $worstScore  = 0;
        foreach ($present as $a) {
            $autoApprove += (int) ($a['auto_approve'] ?? 0) === 1 ? 1 : 0;
            $untrusted   += (int) ($a['untrusted_process'] ?? 0) === 1 ? 1 : 0;
            $mcp         += (int) ($a['mcp_count'] ?? 0);
            $secrets     += (int) ($a['mcp_secret_count'] ?? 0);
            $score = PluginDefendersyncAgent::RISK_SCORES[strtolower((string) ($a['risk_level'] ?? ''))] ?? 0;
            if ($score > $worstScore) {
                $worstScore = $score;
            }
        }
        $worstLevel = (string) (array_search($worstScore, PluginDefendersyncAgent::RISK_SCORES, true) ?: 'none');

        echo '<div class="card mb-3">';
        echo '<div class="card-body py-2 d-flex align-items-center flex-wrap gap-4">';
        echo self::statTile(__('AI agents', 'defendersync'), (string) count($present), '#495057');
        echo self::statTile(__('Auto-approve', 'defendersync'), (string) $autoApprove, $autoApprove > 0 ? '#d63939' : '#495057');
        echo self::statTile(__('Untrusted host process', 'defendersync'), (string) $untrusted, $untrusted > 0 ? '#f59f00' : '#495057');
        echo self::statTile(__('MCP servers', 'defendersync'), (string) $mcp, '#495057');
        echo self::statTile(__('Redacted credentials', 'defendersync'), (string) $secrets, $secrets > 0 ? '#d63939' : '#495057');
        echo self::statTileHtml(__('Worst local risk (DefenderSync)', 'defendersync'), PluginDefendersyncAgent::riskBadge($worstLevel));

        $chip = PluginDefendersyncAgent::deviceFindingsChip($computersId);
        if ($chip !== '') {
            echo self::statTileHtml(__('Defender findings', 'defendersync'), $chip);
        }
        echo '</div>'; // card-body
        echo '<div class="card-footer py-1 small text-muted">'
            . self::esc(__('Local risk is a DefenderSync heuristic, not Microsoft\'s risk level (which requires Microsoft 365 E7 / Agent 365).', 'defendersync'))
            . '</div>';
        echo '</div>'; // card
    }

    /**
     * @param array<int,array<string,mixed>> $present already sorted risk_score DESC, name ASC
     */
    private static function renderAgentsTable(array $present): void
    {
        echo '<div class="card mb-3">';
        echo '<div class="card-header"><h3 class="card-title">';
        echo '<i class="' . self::esc(self::getIcon()) . ' me-2"></i>';
        echo self::esc(sprintf(__('AI agents (%d)', 'defendersync'), count($present)));
        echo '</h3></div>';

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped mb-0">';
        echo '<thead><tr>';
        foreach ([
            __('Name', 'defendersync'),
            __('Vendor', 'defendersync'),
            __('Version', 'defendersync'),
            __('Account', 'defendersync'),
            __('Host process', 'defendersync'),
            __('Auto-approve', 'defendersync'),
            __('MCP local / remote', 'defendersync'),
            __('Local risk (DefenderSync)', 'defendersync'),
            __('Last reported by Defender', 'defendersync'),
            __('First seen', 'defendersync'),
        ] as $th) {
            echo '<th>' . self::esc($th) . '</th>';
        }
        echo '</tr></thead><tbody>';

        foreach ($present as $a) {
            $status = (string) ($a['status'] ?? '');
            echo '<tr>';
            echo '<td>' . PluginDefendersyncAgent::formLinkHtml((int) $a['id'], (string) ($a['name'] ?? ''))
                . ($status !== 'active' ? ' ' . PluginDefendersyncAgent::statusBadge($status) : '')
                . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash((string) ($a['vendor'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash((string) ($a['version'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash(PluginDefendersyncAgent::accountLabel($a)) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash((string) ($a['related_process'] ?? ''))
                . ((int) ($a['untrusted_process'] ?? 0) === 1 ? ' ' . PluginDefendersyncAgent::untrustedChip() : '')
                . '</td>';
            echo '<td>' . PluginDefendersyncAgent::yesNo((int) ($a['auto_approve'] ?? 0) === 1, true) . '</td>';
            echo '<td>' . (int) ($a['mcp_local_count'] ?? 0) . ' / ' . (int) ($a['mcp_remote_count'] ?? 0) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::riskBadge((string) ($a['risk_level'] ?? ''))
                . ' ' . PluginDefendersyncAgent::flagChips((string) ($a['risk_flags'] ?? ''))
                . '</td>';
            echo '<td>' . PluginDefendersyncAgent::dateHtml($a['last_reported'] ?? null) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::dateHtml($a['first_seen'] ?? null) . '</td>';
            echo '</tr>';
        }

        echo '</tbody></table></div>';
        echo '</div>'; // card
    }

    /** Present MCP rows of the present agents of this computer. */
    private static function renderMcpTable(int $computersId): void
    {
        $rows = self::fetchMcps($computersId);
        if (empty($rows)) {
            return;
        }

        echo '<div class="card mb-3">';
        echo '<div class="card-header"><h3 class="card-title">';
        echo '<i class="' . self::esc(PluginDefendersyncAgentmcp::getIcon()) . ' me-2"></i>';
        echo self::esc(sprintf(__('MCP servers (%d)', 'defendersync'), count($rows)));
        echo '</h3></div>';

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped mb-0">';
        echo '<thead><tr>';
        foreach ([
            __('AI agent', 'defendersync'),
            __('Name', 'defendersync'),
            __('Kind', 'defendersync'),
            __('Transport', 'defendersync'),
            __('Command / Endpoint', 'defendersync'),
            __('Redaction', 'defendersync'),
            __('Insecure', 'defendersync'),
        ] as $th) {
            echo '<th>' . self::esc($th) . '</th>';
        }
        echo '</tr></thead><tbody>';

        foreach ($rows as $m) {
            echo '<tr>';
            echo '<td>' . PluginDefendersyncAgent::formLinkHtml((int) $m['agent_row_id'], (string) ($m['agent_name'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::formLink((int) $m['id'], (string) ($m['name'] ?? '')) . '</td>';
            echo '<td>' . self::esc(PluginDefendersyncAgentmcp::kindLabel((string) ($m['mcp_kind'] ?? ''))) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash((string) ($m['transport'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::targetCell($m, 120) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::redactionBadge((int) ($m['redaction'] ?? 0)) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::insecureBadge((int) ($m['insecure'] ?? 0)) . '</td>';
            echo '</tr>';
        }

        echo '</tbody></table></div>';
        echo '</div>'; // card
    }

    /**
     * Gone agents (uninstalled / deleted / absent), collapsed.
     *
     * @param array<int,array<string,mixed>> $gone
     */
    private static function renderHistory(array $gone): void
    {
        if (empty($gone)) {
            return;
        }

        usort($gone, static function (array $a, array $b): int {
            return strcmp((string) ($b['status_changed_at'] ?? ''), (string) ($a['status_changed_at'] ?? ''));
        });

        echo '<details class="card mb-3">';
        echo '<summary class="card-header" style="cursor:pointer">'
            . '<i class="ti ti-history me-2"></i>'
            . self::esc(sprintf(__('History: agents no longer reported (%d)', 'defendersync'), count($gone)))
            . '</summary>';

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped mb-0">';
        echo '<thead><tr>';
        foreach ([
            __('Name', 'defendersync'),
            __('Vendor', 'defendersync'),
            __('Version', 'defendersync'),
            __('Account', 'defendersync'),
            __('Status', 'defendersync'),
            __('Status changed', 'defendersync'),
            __('Last reported by Defender', 'defendersync'),
        ] as $th) {
            echo '<th>' . self::esc($th) . '</th>';
        }
        echo '</tr></thead><tbody>';

        foreach ($gone as $a) {
            echo '<tr class="text-muted">';
            echo '<td>' . PluginDefendersyncAgent::formLinkHtml((int) $a['id'], (string) ($a['name'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash((string) ($a['vendor'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash((string) ($a['version'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash(PluginDefendersyncAgent::accountLabel($a)) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::statusBadge((string) ($a['status'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::dateHtml($a['status_changed_at'] ?? null) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::dateHtml($a['last_reported'] ?? null) . '</td>';
            echo '</tr>';
        }

        echo '</tbody></table></div>';
        echo '</details>';
    }

    // ------------------------------------------------------------------
    // Data access (local tables only)
    // ------------------------------------------------------------------

    /**
     * Every agent row linked to this computer, riskiest first then by name.
     *
     * @return array<int,array<string,mixed>>
     */
    private static function fetchAgents(int $computersId): array
    {
        global $DB;

        if ($computersId <= 0) {
            return [];
        }

        $rows = [];
        try {
            foreach ($DB->request([
                'SELECT' => [
                    'id', 'name', 'vendor', 'version', 'status', 'related_process',
                    'untrusted_process', 'auto_approve', 'account_name', 'account_domain',
                    'mcp_count', 'mcp_local_count', 'mcp_remote_count', 'mcp_secret_count',
                    'risk_level', 'risk_score', 'risk_flags',
                    'last_reported', 'first_seen', 'status_changed_at',
                ],
                'FROM'  => 'glpi_plugin_defendersync_agents',
                'WHERE' => ['computers_id' => $computersId],
                'ORDER' => ['risk_score DESC', 'name ASC'],
            ]) as $row) {
                $rows[] = $row;
            }
        } catch (\Throwable $e) {
            return [];
        }
        return $rows;
    }

    /**
     * Present MCP rows whose agent is present and linked to this computer.
     *
     * @return array<int,array<string,mixed>>
     */
    private static function fetchMcps(int $computersId): array
    {
        global $DB;

        if ($computersId <= 0) {
            return [];
        }

        $rows = [];
        try {
            if (!$DB->tableExists('glpi_plugin_defendersync_agentmcps')) {
                return [];
            }
            foreach ($DB->request([
                'SELECT' => [
                    'm.id', 'm.name', 'm.mcp_kind', 'm.transport', 'm.command_line', 'm.endpoint',
                    'm.redaction', 'm.insecure',
                    'a.id AS agent_row_id', 'a.name AS agent_name',
                ],
                'FROM'       => 'glpi_plugin_defendersync_agentmcps AS m',
                'INNER JOIN' => [
                    'glpi_plugin_defendersync_agents AS a' => [
                        'ON' => ['a' => 'id', 'm' => 'plugin_defendersync_agents_id'],
                    ],
                ],
                'WHERE' => [
                    'a.computers_id' => $computersId,
                    'a.status'       => PluginDefendersyncAgent::PRESENT_STATUSES,
                    'm.status'       => 'present',
                ],
                'ORDER' => ['m.redaction DESC', 'm.insecure DESC', 'a.name ASC', 'm.name ASC'],
            ]) as $row) {
                $rows[] = $row;
            }
        } catch (\Throwable $e) {
            return [];
        }
        return $rows;
    }

    /**
     * True when the findings sync matched this computer to a Defender device
     * (Exposure answer present and not unmatched). False on any error.
     */
    private static function isDefenderMatched(int $computersId): bool
    {
        try {
            $exposure = PluginDefendersyncExposure::forComputer($computersId);
        } catch (\Throwable $e) {
            return false;
        }
        return $exposure !== null && ($exposure['match_status'] ?? 'matched') !== 'unmatched';
    }

    // ------------------------------------------------------------------
    // Presentation helpers
    // ------------------------------------------------------------------

    /** Copy of PluginDefendersyncSecurity::statTile() (value escaped). */
    private static function statTile(string $label, string $value, string $color): string
    {
        return '<div class="text-center">'
            . '<div class="text-muted small text-uppercase">' . htmlspecialchars($label) . '</div>'
            . '<div class="h5 mb-0" style="color:' . $color . '">' . htmlspecialchars($value) . '</div>'
            . '</div>';
    }

    /** statTile() variant whose value is HTML already escaped by its builder (badges, chips). */
    private static function statTileHtml(string $label, string $html): string
    {
        return '<div class="text-center">'
            . '<div class="text-muted small text-uppercase">' . htmlspecialchars($label) . '</div>'
            . '<div class="h5 mb-0">' . $html . '</div>'
            . '</div>';
    }

    private static function esc(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
