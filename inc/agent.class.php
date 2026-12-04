<?php

/**
 * AI agent inventory (1.4.0) — one row per Defender AgentId (one local AI
 * agent x one device x one account), read from the Defender XDR AgentsInfo
 * table by PluginDefendersyncAgentsync (Microsoft Graph advanced hunting).
 *
 * The table is sync-owned and read-only in the UI (no create/update/delete).
 * Every text column (name, vendor, process, account, device, MCP command /
 * endpoint) comes from the endpoint itself and is attacker-influenced: every
 * value is escaped on output, including tooltips.
 *
 * Front pages (names must match the class for GLPI's URL derivation):
 *   front/agent.php       — search list (Search::show)
 *   front/agent.form.php  — one agent: detail, device, MCP servers, same agent elsewhere
 *
 * Gated by the right `plugin_defendersync_agent` (READ). Entity scoping comes
 * from the `entities_id` column (the linked computer's entity, 0 when unlinked).
 *
 * The local risk (computeRisk) is a DefenderSync heuristic, NOT Microsoft's
 * agent risk level (that one needs Microsoft 365 E7 / Agent 365).
 */
class PluginDefendersyncAgent extends CommonDBTM
{
    /** Statuses of an agent Defender still reports. */
    public const PRESENT_STATUSES = ['active', 'blocked'];

    /** Statuses of a gone agent (Defender said so, or inferred by the guarded absent sweep). */
    public const GONE_STATUSES = ['uninstalled', 'deleted', 'absent'];

    /** Local risk level => score (risk_score column). */
    public const RISK_SCORES = ['none' => 0, 'low' => 1, 'medium' => 2, 'high' => 3];

    /** Separator of the risk_flags column. */
    public const FLAG_SEPARATOR = ',';

    public static $rightname = 'plugin_defendersync_agent';

    /** Per-request cache of computerLink() lookups: id => label (null = not readable). */
    private static array $computerLabels = [];

    public static function getTypeName($nb = 0)
    {
        return _n('AI agent', 'AI agents', $nb, 'defendersync');
    }

    public static function getIcon(): string
    {
        return 'ti ti-robot';
    }

    // Sync-owned, read-only in the UI.
    public static function canCreate(): bool
    {
        return false;
    }

    public static function canUpdate(): bool
    {
        return false;
    }

    public static function canDelete(): bool
    {
        return false;
    }

    public static function canPurge(): bool
    {
        return false;
    }

    // ------------------------------------------------------------------
    // Search engine integration
    // ------------------------------------------------------------------

    /**
     * Default list: present agents (active or blocked), riskiest first.
     * Applies only while the user has no search of their own.
     */
    public static function getDefaultSearchRequest(): array
    {
        return [
            'criteria' => [
                ['field' => 6, 'searchtype' => 'contains', 'value' => '^active$'],
                ['link' => 'OR', 'field' => 6, 'searchtype' => 'contains', 'value' => '^blocked$'],
            ],
            'sort'  => 17,
            'order' => 'DESC',
        ];
    }

    public function rawSearchOptions()
    {
        $tab = [];

        $tab[] = [
            'id'   => 'common',
            'name' => self::getTypeName(2),
        ];

        // [id, field, datatype, label]. id 22 is reserved: account_sid is form only.
        $own = [
            [1, 'name', 'itemlink', __('Name', 'defendersync')],
            [2, 'id', 'number', __('ID')],
            [3, 'vendor', 'string', __('Vendor', 'defendersync')],
            [4, 'version', 'string', __('Version', 'defendersync')],
            [5, 'platform', 'string', __('Platform', 'defendersync')],
            [6, 'status', 'string', __('Status', 'defendersync')],
            [7, 'lifecycle_status', 'string', __('Defender lifecycle status', 'defendersync')],
            [8, 'related_process', 'string', __('Host process', 'defendersync')],
            [9, 'untrusted_process', 'bool', __('Untrusted host process', 'defendersync')],
            [10, 'auto_approve', 'bool', __('Auto-approve', 'defendersync')],
            [11, 'mcp_count', 'number', __('MCP servers', 'defendersync')],
            [12, 'mcp_local_count', 'number', __('Local MCP servers', 'defendersync')],
            [13, 'mcp_remote_count', 'number', __('Remote MCP servers', 'defendersync')],
            [14, 'mcp_secret_count', 'number', __('MCP servers with a redacted credential', 'defendersync')],
            [15, 'mcp_insecure_count', 'number', __('Insecure remote MCP servers', 'defendersync')],
            [16, 'risk_level', 'string', __('Local risk (DefenderSync)', 'defendersync')],
            [17, 'risk_score', 'number', __('Local risk score', 'defendersync')],
            [18, 'risk_flags', 'string', __('Risk flags', 'defendersync')],
            [19, 'device_name', 'string', __('Reported device name', 'defendersync')],
            [20, 'account_name', 'string', __('Account', 'defendersync')],
            [21, 'account_domain', 'string', __('Account domain', 'defendersync')],
            [23, 'aad_device_id', 'string', __('Entra device ID', 'defendersync')],
            [24, 'defender_machine_id', 'string', __('Defender machine ID', 'defendersync')],
            [25, 'link_status', 'string', __('Computer link', 'defendersync')],
            [26, 'match_method', 'string', __('Match method', 'defendersync')],
            [27, 'last_reported', 'datetime', __('Last reported by Defender', 'defendersync')],
            [28, 'last_updated', 'datetime', __('Agent profile updated', 'defendersync')],
            [29, 'first_seen', 'datetime', __('First seen', 'defendersync')],
            [30, 'last_seen', 'datetime', __('Last seen', 'defendersync')],
            [31, 'status_changed_at', 'datetime', __('Status changed', 'defendersync')],
            [32, 'agent_id', 'string', __('Defender agent ID', 'defendersync')],
            [33, 'mcp_list_complete', 'bool', __('MCP list complete', 'defendersync')],
        ];

        foreach ($own as [$id, $field, $datatype, $label]) {
            $tab[] = [
                'id'            => $id,
                'table'         => self::getTable(),
                'field'         => $field,
                'name'          => $label,
                'datatype'      => $datatype,
                'massiveaction' => false,
            ];
        }

        $tab[] = [
            'id'            => 40,
            'table'         => 'glpi_computers',
            'field'         => 'name',
            'linkfield'     => 'computers_id',
            'name'          => Computer::getTypeName(1),
            'datatype'      => 'itemlink',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id'            => 80,
            'table'         => 'glpi_entities',
            'field'         => 'completename',
            'name'          => Entity::getTypeName(1),
            'datatype'      => 'dropdown',
            'massiveaction' => false,
        ];

        return $tab;
    }

    // ------------------------------------------------------------------
    // Item page
    // ------------------------------------------------------------------

    /**
     * Render one agent: header, detail grid, device card, MCP servers card and
     * the "same agent on other computers" reverse view. Local tables only.
     */
    public function showAgent(): void
    {
        $f  = $this->fields;
        $id = (int) $this->getID();

        echo '<div class="container-fluid mt-2">';

        // Run-health banner of the AI agent job (escaped inside the helper).
        echo PluginDefendersyncAgentsync::runHealthBanner();

        // ── Header card ─────────────────────────────────────────────────────
        echo '<div class="card mb-3">';
        echo '<div class="card-header d-flex align-items-center flex-wrap gap-2">';
        echo '<h3 class="card-title mb-0">';
        echo '<i class="' . self::esc(self::getIcon()) . ' me-2"></i>';
        echo self::esc((string) ($f['name'] ?? ''));
        echo '</h3>';
        echo self::statusBadge((string) ($f['status'] ?? ''));
        echo self::riskBadge((string) ($f['risk_level'] ?? ''));
        echo self::flagChips((string) ($f['risk_flags'] ?? ''));
        echo '</div>'; // card-header
        echo '<div class="card-body">';

        echo '<div class="row g-3">';

        $detail = static function (string $label, string $html): void {
            echo '<div class="col-md-3 col-6">';
            echo '<div class="text-muted small text-uppercase">' . self::esc($label) . '</div>';
            echo '<div>' . $html . '</div>';
            echo '</div>';
        };

        $untrusted = (int) ($f['untrusted_process'] ?? 0) === 1;

        $detail(__('Vendor', 'defendersync'), self::textOrDash((string) ($f['vendor'] ?? '')));
        $detail(__('Version', 'defendersync'), self::textOrDash((string) ($f['version'] ?? '')));
        $detail(
            __('Host process', 'defendersync'),
            self::textOrDash((string) ($f['related_process'] ?? ''))
                . ($untrusted ? ' ' . self::untrustedChip() : '')
        );
        $detail(__('Auto-approve', 'defendersync'), self::yesNo((int) ($f['auto_approve'] ?? 0) === 1, true));
        $detail(__('Trusted host process', 'defendersync'), self::yesNo(!$untrusted, false));

        $detail(__('Defender lifecycle status', 'defendersync'), self::textOrDash((string) ($f['lifecycle_status'] ?? '')));
        $detail(__('Status', 'defendersync'), self::statusBadge((string) ($f['status'] ?? '')));
        $detail(__('Defender agent ID', 'defendersync'), self::textOrDash((string) ($f['agent_id'] ?? '')));
        $detail(__('Account', 'defendersync'), self::textOrDash(self::accountLabel($f)));
        $detail(__('Account SID', 'defendersync'), self::textOrDash((string) ($f['account_sid'] ?? '')));

        $detail(__('Last reported by Defender', 'defendersync'), self::dateHtml($f['last_reported'] ?? null));
        $detail(__('Agent profile updated', 'defendersync'), self::dateHtml($f['last_updated'] ?? null));
        $detail(__('First seen', 'defendersync'), self::dateHtml($f['first_seen'] ?? null));
        $detail(__('Last seen', 'defendersync'), self::dateHtml($f['last_seen'] ?? null));
        $detail(__('Status changed', 'defendersync'), self::dateHtml($f['status_changed_at'] ?? null));

        $detail(
            __('Local risk (DefenderSync)', 'defendersync'),
            self::riskBadge((string) ($f['risk_level'] ?? ''))
                . '<div class="small text-muted">'
                . self::esc(__('Plugin heuristic. Not Microsoft\'s risk level, which requires Microsoft 365 E7 / Agent 365.', 'defendersync'))
                . '</div>'
        );

        echo '</div>'; // row
        echo '</div></div>'; // card-body, card

        // ── Device card ─────────────────────────────────────────────────────
        $computersId = (int) ($f['computers_id'] ?? 0);

        echo '<div class="card mb-3">';
        echo '<div class="card-header"><h3 class="card-title">';
        echo '<i class="ti ti-device-desktop me-2"></i>' . self::esc(__('Device', 'defendersync'));
        echo '</h3></div>';
        echo '<div class="card-body">';
        echo '<div class="row g-3">';

        $detail(Computer::getTypeName(1), self::computerLink($computersId, (string) ($f['device_name'] ?? '')));
        $detail(__('Computer link', 'defendersync'), self::esc(self::linkStatusLabel((string) ($f['link_status'] ?? ''))));
        $detail(__('Match method', 'defendersync'), self::esc(self::matchMethodLabel((string) ($f['match_method'] ?? ''))));
        $detail(__('Reported device name', 'defendersync'), self::textOrDash((string) ($f['device_name'] ?? '')));
        $detail(__('Entra device ID', 'defendersync'), self::textOrDash((string) ($f['aad_device_id'] ?? '')));
        $detail(__('Defender machine ID', 'defendersync'), self::textOrDash((string) ($f['defender_machine_id'] ?? '')));

        $findingsChip = self::deviceFindingsChip($computersId);
        if ($findingsChip !== '') {
            $detail(__('Defender findings', 'defendersync'), $findingsChip);
        }

        echo '</div>'; // row
        echo '</div></div>'; // card-body, card

        // ── MCP servers card ────────────────────────────────────────────────
        $this->renderMcpCard($id, (int) ($f['mcp_list_complete'] ?? 0) === 1);

        // ── Same agent on other computers (reverse view) ────────────────────
        $this->renderSameAgentElsewhere($id, (string) ($f['name'] ?? ''), (string) ($f['vendor'] ?? ''));

        echo '</div>'; // container
    }

    /**
     * MCP servers of this agent (present first, removed rows dimmed).
     */
    private function renderMcpCard(int $agentRowId, bool $listComplete): void
    {
        global $DB;

        $rows = [];
        try {
            if ($DB->tableExists('glpi_plugin_defendersync_agentmcps')) {
                foreach ($DB->request([
                    'SELECT' => [
                        'id', 'mcp_kind', 'name', 'transport', 'command_line', 'endpoint',
                        'redaction', 'insecure', 'status', 'first_seen', 'last_seen',
                    ],
                    'FROM'  => 'glpi_plugin_defendersync_agentmcps',
                    'WHERE' => ['plugin_defendersync_agents_id' => $agentRowId],
                    // 'present' sorts before 'removed', so present rows come first.
                    'ORDER' => ['status ASC', 'mcp_kind ASC', 'name ASC'],
                ]) as $row) {
                    $rows[] = $row;
                }
            }
        } catch (\Throwable $e) {
            $rows = [];
        }

        echo '<div class="card mb-3">';
        echo '<div class="card-header"><h3 class="card-title">';
        echo '<i class="' . self::esc(PluginDefendersyncAgentmcp::getIcon()) . ' me-2"></i>';
        echo self::esc(sprintf(__('MCP servers (%d)', 'defendersync'), count($rows)));
        echo '</h3></div>';

        if (!$listComplete) {
            echo '<div class="card-body pb-0">';
            echo '<div class="alert alert-warning py-2 mb-2"><i class="ti ti-alert-triangle me-1"></i>'
                . self::esc(__('Defender\'s MCP list for this agent was incomplete or above 25 entries; entries not reported are kept as they were.', 'defendersync'))
                . '</div>';
            echo '</div>';
        }

        if (empty($rows)) {
            echo '<div class="card-body text-muted">'
                . self::esc(__('No MCP server recorded for this agent.', 'defendersync'))
                . '</div></div>';
            return;
        }

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped mb-0">';
        echo '<thead><tr>';
        foreach ([
            __('Kind', 'defendersync'),
            __('Name', 'defendersync'),
            __('Transport', 'defendersync'),
            __('Command / Endpoint', 'defendersync'),
            __('Redaction', 'defendersync'),
            __('Insecure', 'defendersync'),
            __('Status', 'defendersync'),
            __('First seen', 'defendersync'),
            __('Last seen', 'defendersync'),
        ] as $th) {
            echo '<th>' . self::esc($th) . '</th>';
        }
        echo '</tr></thead><tbody>';

        foreach ($rows as $m) {
            $removed = ((string) ($m['status'] ?? '')) === 'removed';
            echo '<tr' . ($removed ? ' class="text-muted" style="opacity:.6"' : '') . '>';
            echo '<td>' . self::esc(PluginDefendersyncAgentmcp::kindLabel((string) ($m['mcp_kind'] ?? ''))) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::formLink((int) $m['id'], (string) ($m['name'] ?? '')) . '</td>';
            echo '<td>' . self::textOrDash((string) ($m['transport'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::targetCell($m, 120) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::redactionBadge((int) ($m['redaction'] ?? 0)) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::insecureBadge((int) ($m['insecure'] ?? 0)) . '</td>';
            echo '<td>' . PluginDefendersyncAgentmcp::statusBadge((string) ($m['status'] ?? '')) . '</td>';
            echo '<td>' . self::dateHtml($m['first_seen'] ?? null) . '</td>';
            echo '<td>' . self::dateHtml($m['last_seen'] ?? null) . '</td>';
            echo '</tr>';
        }

        echo '</tbody></table></div>';
        echo '</div>'; // card
    }

    /**
     * Present installs of the same agent (same name and vendor) elsewhere,
     * restricted to the user's active entities, at most 200 rows.
     */
    private function renderSameAgentElsewhere(int $agentRowId, string $name, string $vendor): void
    {
        global $DB;

        if (trim($name) === '') {
            return;
        }

        $table = self::getTable();
        $where = array_merge(
            [
                $table . '.name'   => $name,
                $table . '.vendor' => $vendor,
                $table . '.status' => self::PRESENT_STATUSES,
                $table . '.id'     => ['<>', $agentRowId],
            ],
            getEntitiesRestrictCriteria($table, '', '', false)
        );

        $total = 0;
        $rows  = [];
        try {
            $count = $DB->request([
                'COUNT' => 'cpt',
                'FROM'  => $table,
                'WHERE' => $where,
            ])->current();
            $total = (int) ($count['cpt'] ?? 0);

            if ($total > 0) {
                foreach ($DB->request([
                    'SELECT' => [
                        'id', 'computers_id', 'device_name', 'account_name', 'account_domain',
                        'auto_approve', 'untrusted_process', 'mcp_count', 'risk_level', 'last_reported',
                    ],
                    'FROM'  => $table,
                    'WHERE' => $where,
                    'ORDER' => ['risk_score DESC', 'last_reported DESC'],
                    'LIMIT' => 200,
                ]) as $row) {
                    $rows[] = $row;
                }
            }
        } catch (\Throwable $e) {
            $total = 0;
            $rows  = [];
        }

        echo '<div class="card mb-3">';
        echo '<div class="card-header"><h3 class="card-title">';
        echo '<i class="ti ti-devices me-2"></i>';
        echo self::esc(sprintf(__('Same agent on other computers (%d)', 'defendersync'), $total));
        echo '</h3></div>';

        if (empty($rows)) {
            echo '<div class="card-body text-muted">'
                . self::esc(__('No other present install of this agent in your entities.', 'defendersync'))
                . '</div></div>';
            return;
        }

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped mb-0">';
        echo '<thead><tr>';
        foreach ([
            Computer::getTypeName(1),
            __('Account', 'defendersync'),
            __('Auto-approve', 'defendersync'),
            __('Untrusted host process', 'defendersync'),
            __('MCP servers', 'defendersync'),
            __('Local risk (DefenderSync)', 'defendersync'),
            __('Last reported by Defender', 'defendersync'),
        ] as $th) {
            echo '<th>' . self::esc($th) . '</th>';
        }
        echo '</tr></thead><tbody>';

        foreach ($rows as $r) {
            echo '<tr>';
            echo '<td>' . self::computerLink((int) ($r['computers_id'] ?? 0), (string) ($r['device_name'] ?? ''))
                . ' <a href="' . self::esc(self::getFormURLWithID((int) $r['id'])) . '" title="'
                . self::esc(__('Open this agent install', 'defendersync')) . '"><i class="ti ti-robot"></i></a></td>';
            echo '<td>' . self::textOrDash(self::accountLabel($r)) . '</td>';
            echo '<td>' . self::yesNo((int) ($r['auto_approve'] ?? 0) === 1, true) . '</td>';
            echo '<td>' . self::yesNo((int) ($r['untrusted_process'] ?? 0) === 1, true) . '</td>';
            echo '<td>' . (int) ($r['mcp_count'] ?? 0) . '</td>';
            echo '<td>' . self::riskBadge((string) ($r['risk_level'] ?? '')) . '</td>';
            echo '<td>' . self::dateHtml($r['last_reported'] ?? null) . '</td>';
            echo '</tr>';
        }

        echo '</tbody></table></div>';
        if ($total > count($rows)) {
            echo '<div class="card-footer small text-muted">'
                . self::esc(sprintf(__('Showing the first %d of %d installs.', 'defendersync'), count($rows), $total))
                . '</div>';
        }
        echo '</div>'; // card
    }

    // ------------------------------------------------------------------
    // Derived risk (section 9): pure, used by the sync and the views
    // ------------------------------------------------------------------

    /**
     * Local risk heuristic. Flags in this order: auto_approve,
     * untrusted_process, mcp_secret, mcp_insecure_remote, mcp_present,
     * joined with FLAG_SEPARATOR (",").
     *
     * @param array{auto_approve:int,untrusted_process:int,mcp_count:int,mcp_secret_count:int,mcp_insecure_count:int} $f
     * @return array{level:string, score:int, flags:string}
     */
    public static function computeRisk(array $f): array
    {
        $autoApprove = (int) ($f['auto_approve'] ?? 0) === 1;
        $untrusted   = (int) ($f['untrusted_process'] ?? 0) === 1;
        $secret      = (int) ($f['mcp_secret_count'] ?? 0) > 0;
        $insecure    = (int) ($f['mcp_insecure_count'] ?? 0) > 0;
        $mcpPresent  = (int) ($f['mcp_count'] ?? 0) > 0;

        $flags = [];
        if ($autoApprove) {
            $flags[] = 'auto_approve';
        }
        if ($untrusted) {
            $flags[] = 'untrusted_process';
        }
        if ($secret) {
            $flags[] = 'mcp_secret';
        }
        if ($insecure) {
            $flags[] = 'mcp_insecure_remote';
        }
        if ($mcpPresent) {
            $flags[] = 'mcp_present';
        }

        if (($autoApprove && $untrusted) || $secret || ($autoApprove && $insecure)) {
            $level = 'high';
        } elseif ($autoApprove || $untrusted || $insecure) {
            $level = 'medium';
        } elseif ($mcpPresent) {
            $level = 'low';
        } else {
            $level = 'none';
        }

        return [
            'level' => $level,
            'score' => self::RISK_SCORES[$level],
            'flags' => implode(self::FLAG_SEPARATOR, $flags),
        ];
    }

    // ------------------------------------------------------------------
    // Render helpers (every one escapes its own output)
    // ------------------------------------------------------------------

    public static function riskBadge(string $level): string
    {
        $map = [
            'high'   => ['#d63939', __('High', 'defendersync')],
            'medium' => ['#f59f00', __('Medium', 'defendersync')],
            'low'    => ['#74b816', __('Low', 'defendersync')],
            'none'   => ['#6c757d', __('None', 'defendersync')],
        ];
        $key = strtolower(trim($level));
        [$color, $label] = $map[$key] ?? ['#6c757d', __('Unknown', 'defendersync')];

        return '<span class="badge" style="background:' . $color . ';color:#fff" title="'
            . self::esc(__('Local risk (DefenderSync): not Microsoft\'s risk level', 'defendersync')) . '">'
            . self::esc($label) . '</span>';
    }

    public static function statusBadge(string $status): string
    {
        $map = [
            'active'      => ['bg-green-lt', __('Active', 'defendersync')],
            'blocked'     => ['bg-orange-lt', __('Blocked', 'defendersync')],
            'uninstalled' => ['bg-secondary-lt', __('Uninstalled', 'defendersync')],
            'deleted'     => ['bg-secondary-lt', __('Deleted', 'defendersync')],
            'absent'      => ['bg-yellow-lt', __('Absent (not reported for 29+ days)', 'defendersync')],
        ];
        $key = strtolower(trim($status));
        [$class, $label] = $map[$key] ?? ['bg-secondary-lt', $status !== '' ? $status : __('Unknown', 'defendersync')];

        return '<span class="badge ' . $class . '">' . self::esc($label) . '</span>';
    }

    /** Chips for the stored risk_flags list; unknown flags are ignored. */
    public static function flagChips(string $riskFlags): string
    {
        $map = [
            'auto_approve'        => ['bg-red-lt', 'ti-checks', __('Auto-approve', 'defendersync')],
            'untrusted_process'   => ['bg-orange-lt', 'ti-alert-triangle', __('Untrusted host process', 'defendersync')],
            'mcp_secret'          => ['bg-red-lt', 'ti-key', __('Credential in MCP config', 'defendersync')],
            'mcp_insecure_remote' => ['bg-yellow-lt', 'ti-lock-open', __('Insecure remote MCP server', 'defendersync')],
            'mcp_present'         => ['bg-azure-lt', 'ti-plug-connected', __('MCP servers', 'defendersync')],
        ];

        $html = '';
        $done = [];
        foreach (explode(self::FLAG_SEPARATOR, $riskFlags) as $flag) {
            $flag = strtolower(trim($flag));
            if ($flag === '' || isset($done[$flag]) || !isset($map[$flag])) {
                continue;
            }
            $done[$flag] = true;
            [$class, $icon, $label] = $map[$flag];
            $html .= '<span class="badge ' . $class . ' me-1"><i class="ti ' . $icon . ' me-1"></i>'
                . self::esc($label) . '</span>';
        }
        return $html;
    }

    /**
     * Link to the computer's AI agents tab when the user may read it; otherwise
     * the escaped fallback label (Defender-reported device name) or a dash.
     */
    public static function computerLink(int $computersId, string $fallbackLabel = ''): string
    {
        if ($computersId > 0) {
            if (!array_key_exists($computersId, self::$computerLabels)) {
                $label = null;
                try {
                    $computer = new Computer();
                    if ($computer->can($computersId, READ)) {
                        $name  = trim((string) ($computer->fields['name'] ?? ''));
                        $label = $name !== '' ? $name : ('#' . $computersId);
                    }
                } catch (\Throwable $e) {
                    $label = null;
                }
                self::$computerLabels[$computersId] = $label;
            }

            $label = self::$computerLabels[$computersId];
            if ($label !== null) {
                $url = Computer::getFormURLWithID($computersId)
                    . '&forcetab=' . urlencode('PluginDefendersyncAgenttab$1');
                return '<a href="' . self::esc($url) . '">' . self::esc($label) . '</a>';
            }
        }

        $fallbackLabel = trim($fallbackLabel);
        return $fallbackLabel !== ''
            ? self::esc($fallbackLabel)
            : '<span class="text-muted">—</span>';
    }

    public static function truncate(string $t, int $len): string
    {
        return mb_strlen($t) > $len ? mb_substr($t, 0, $len - 1) . '…' : $t;
    }

    /**
     * "On a device with Defender findings" chip (render only, never stored):
     * shown when the computer is linked, the user holds the Security right and
     * the findings sync rates it crit or warn. Links to the Security tab.
     */
    public static function deviceFindingsChip(int $computersId): string
    {
        if ($computersId <= 0 || !Session::haveRight(PluginDefendersyncProfile::RIGHT_SECURITY, READ)) {
            return '';
        }

        try {
            $level = PluginDefendersyncExposure::statusLevel(PluginDefendersyncExposure::forComputer($computersId));
        } catch (\Throwable $e) {
            return '';
        }

        if ($level === 'crit') {
            $class = 'bg-red-lt';
            $label = __('Device has critical Defender findings', 'defendersync');
        } elseif ($level === 'warn') {
            $class = 'bg-orange-lt';
            $label = __('Device has high Defender findings', 'defendersync');
        } else {
            return '';
        }

        $url = Computer::getFormURLWithID($computersId)
            . '&forcetab=' . urlencode('PluginDefendersyncSecurity$1');
        return '<a class="badge ' . $class . ' text-decoration-none" href="' . self::esc($url) . '">'
            . '<i class="ti ti-shield-exclamation me-1"></i>' . self::esc($label) . '</a>';
    }

    /** Escaped link to one agent's form page (label falls back to "#id"). */
    public static function formLinkHtml(int $id, string $name): string
    {
        $label = trim($name) !== '' ? trim($name) : ('#' . $id);
        if ($id <= 0) {
            return self::esc($label);
        }
        return '<a href="' . self::esc(self::getFormURLWithID($id)) . '">' . self::esc($label) . '</a>';
    }

    /** "DOMAIN\name", "name", or '' (plain text, NOT escaped). */
    public static function accountLabel(array $row): string
    {
        $name   = trim((string) ($row['account_name'] ?? ''));
        $domain = trim((string) ($row['account_domain'] ?? ''));
        if ($name === '') {
            return '';
        }
        return $domain !== '' ? $domain . '\\' . $name : $name;
    }

    /** Escaped GLPI date-time, or a muted dash. */
    public static function dateHtml($value): string
    {
        $v = trim((string) ($value ?? ''));
        if ($v === '') {
            return '<span class="text-muted">—</span>';
        }
        return self::esc((string) Html::convDateTime($v));
    }

    /** Escaped text, or a muted dash when empty. */
    public static function textOrDash(string $text): string
    {
        $text = trim($text);
        return $text !== '' ? self::esc($text) : '<span class="text-muted">—</span>';
    }

    public static function untrustedChip(): string
    {
        return '<span class="badge bg-orange-lt"><i class="ti ti-alert-triangle me-1"></i>'
            . self::esc(__('untrusted', 'defendersync')) . '</span>';
    }

    /**
     * Yes / No; $yesIsBad colours a Yes as a warning (auto-approve, untrusted).
     */
    public static function yesNo(bool $yes, bool $yesIsBad): string
    {
        if ($yes) {
            return $yesIsBad
                ? '<span class="badge bg-red-lt">' . self::esc(__('Yes', 'defendersync')) . '</span>'
                : self::esc(__('Yes', 'defendersync'));
        }
        return self::esc(__('No', 'defendersync'));
    }

    public static function linkStatusLabel(string $linkStatus): string
    {
        switch ($linkStatus) {
            case 'matched':
                return __('Matched', 'defendersync');
            case 'kept':
                return __('Kept (no fresh unique match, previous link retained)', 'defendersync');
            case 'ambiguous':
                return __('Ambiguous (several computers match)', 'defendersync');
            case 'unmatched':
                return __('Not matched', 'defendersync');
            default:
                return $linkStatus !== '' ? $linkStatus : '—';
        }
    }

    public static function matchMethodLabel(string $method): string
    {
        switch ($method) {
            case 'machine_id':
                return __('Defender machine ID', 'defendersync');
            case 'hostname':
                return __('Hostname', 'defendersync');
            default:
                return $method !== '' ? $method : '—';
        }
    }

    private static function esc(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
