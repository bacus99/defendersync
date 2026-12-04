<?php

/**
 * AI agent inventory (1.4.0) — one MCP server declared by one local AI agent
 * install (child of PluginDefendersyncAgent), read from AgentsInfo:
 *   - mcp_kind 'local'  : from localAgentMetadata.localMcps (command_line, SCRUBBED)
 *   - mcp_kind 'remote' : from McpServers (endpoint, SCRUBBED; endpoint_host)
 * Stored text is already redacted by PluginDefendersyncSecretscrub; it is still
 * attacker-influenced and is escaped on every output, including tooltips.
 *
 * Sync-owned, read-only in the UI. Same right as the agents
 * (`plugin_defendersync_agent`, READ); entity scoping through `entities_id`.
 *
 * Front pages: front/agentmcp.php (search list), front/agentmcp.form.php (one row).
 */
class PluginDefendersyncAgentmcp extends CommonDBTM
{
    public static $rightname = 'plugin_defendersync_agent';

    public static function getTypeName($nb = 0)
    {
        return _n('AI agent MCP server', 'AI agent MCP servers', $nb, 'defendersync');
    }

    public static function getIcon(): string
    {
        return 'ti ti-plug-connected';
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
     * Default list: present MCP servers, most recently seen first.
     * Applies only while the user has no search of their own.
     */
    public static function getDefaultSearchRequest(): array
    {
        return [
            'criteria' => [
                ['field' => 10, 'searchtype' => 'contains', 'value' => '^present$'],
            ],
            'sort'  => 12,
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

        // [id, field, datatype, label]
        $own = [
            [1, 'name', 'itemlink', __('Name', 'defendersync')],
            [2, 'id', 'number', __('ID')],
            [3, 'mcp_kind', 'string', __('Kind', 'defendersync')],
            [4, 'transport', 'string', __('Transport', 'defendersync')],
            [5, 'command_line', 'text', __('Launch command (redacted)', 'defendersync')],
            [6, 'endpoint', 'string', __('Endpoint (redacted)', 'defendersync')],
            [7, 'endpoint_host', 'string', __('Endpoint host', 'defendersync')],
            [8, 'redaction', 'number', __('Redaction level', 'defendersync')],
            [9, 'insecure', 'bool', __('Insecure transport', 'defendersync')],
            [10, 'status', 'string', __('Status', 'defendersync')],
            [11, 'first_seen', 'datetime', __('First seen', 'defendersync')],
            [12, 'last_seen', 'datetime', __('Last seen', 'defendersync')],
            [13, 'status_changed_at', 'datetime', __('Status changed', 'defendersync')],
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

        // Parent agent (same join for 20 / 21 / 22).
        $agentTable = PluginDefendersyncAgent::getTable();
        $tab[] = [
            'id'            => 20,
            'table'         => $agentTable,
            'field'         => 'name',
            'linkfield'     => 'plugin_defendersync_agents_id',
            'name'          => __('AI agent', 'defendersync'),
            'datatype'      => 'itemlink',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id'            => 21,
            'table'         => $agentTable,
            'field'         => 'vendor',
            'linkfield'     => 'plugin_defendersync_agents_id',
            'name'          => __('Agent vendor', 'defendersync'),
            'datatype'      => 'string',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id'            => 22,
            'table'         => $agentTable,
            'field'         => 'status',
            'linkfield'     => 'plugin_defendersync_agents_id',
            'name'          => __('Agent status', 'defendersync'),
            'datatype'      => 'string',
            'massiveaction' => false,
        ];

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
     * Render one MCP server row: detail grid + "same MCP server elsewhere".
     * Local tables only.
     */
    public function showMcp(): void
    {
        global $DB;

        $f = $this->fields;

        // Parent agent (for the link, the account and the device fallback label).
        $agent = null;
        $agentsId = (int) ($f['plugin_defendersync_agents_id'] ?? 0);
        if ($agentsId > 0) {
            try {
                $row = $DB->request([
                    'SELECT' => ['id', 'name', 'status', 'device_name', 'account_name', 'account_domain'],
                    'FROM'   => PluginDefendersyncAgent::getTable(),
                    'WHERE'  => ['id' => $agentsId],
                ])->current();
                $agent = is_array($row) ? $row : null;
            } catch (\Throwable $e) {
                $agent = null;
            }
        }

        echo '<div class="container-fluid mt-2">';

        // Run-health banner of the AI agent job (escaped inside the helper).
        echo PluginDefendersyncAgentsync::runHealthBanner();

        // ── Detail card ─────────────────────────────────────────────────────
        echo '<div class="card mb-3">';
        echo '<div class="card-header d-flex align-items-center flex-wrap gap-2">';
        echo '<h3 class="card-title mb-0">';
        echo '<i class="' . self::esc(self::getIcon()) . ' me-2"></i>';
        echo self::esc((string) ($f['name'] ?? ''));
        echo '</h3>';
        echo self::statusBadge((string) ($f['status'] ?? ''));
        echo self::redactionBadge((int) ($f['redaction'] ?? 0), false);
        echo self::insecureBadge((int) ($f['insecure'] ?? 0), false);
        echo '<div class="ms-auto">';
        echo '<a class="btn btn-sm btn-outline-secondary" href="' . self::esc(self::getSearchURL()) . '">'
            . '<i class="ti ti-list me-1"></i>' . self::esc(self::getTypeName(Session::getPluralNumber())) . '</a>';
        echo '</div>';
        echo '</div>'; // card-header
        echo '<div class="card-body">';

        echo '<div class="row g-3">';

        $detail = static function (string $label, string $html): void {
            echo '<div class="col-md-3 col-6">';
            echo '<div class="text-muted small text-uppercase">' . self::esc($label) . '</div>';
            echo '<div>' . $html . '</div>';
            echo '</div>';
        };

        $isRemote = ((string) ($f['mcp_kind'] ?? '')) === 'remote';

        $detail(__('Kind', 'defendersync'), self::esc(self::kindLabel((string) ($f['mcp_kind'] ?? ''))));
        $detail(__('Name', 'defendersync'), PluginDefendersyncAgent::textOrDash((string) ($f['name'] ?? '')));
        $detail(__('Transport', 'defendersync'), PluginDefendersyncAgent::textOrDash((string) ($f['transport'] ?? '')));
        if ($isRemote) {
            $detail(__('Endpoint host', 'defendersync'), PluginDefendersyncAgent::textOrDash((string) ($f['endpoint_host'] ?? '')));
        }
        $detail(__('Redaction', 'defendersync'), self::redactionBadge((int) ($f['redaction'] ?? 0)));
        $detail(__('Insecure transport', 'defendersync'), self::insecureBadge((int) ($f['insecure'] ?? 0)));
        $detail(__('Status', 'defendersync'), self::statusBadge((string) ($f['status'] ?? '')));
        $detail(
            __('AI agent', 'defendersync'),
            $agent !== null
                ? PluginDefendersyncAgent::formLinkHtml((int) $agent['id'], (string) ($agent['name'] ?? ''))
                    . ' ' . PluginDefendersyncAgent::statusBadge((string) ($agent['status'] ?? ''))
                : '<span class="text-muted">—</span>'
        );
        $detail(
            Computer::getTypeName(1),
            PluginDefendersyncAgent::computerLink(
                (int) ($f['computers_id'] ?? 0),
                (string) ($agent['device_name'] ?? '')
            )
        );
        $detail(
            __('Account', 'defendersync'),
            PluginDefendersyncAgent::textOrDash($agent !== null ? PluginDefendersyncAgent::accountLabel($agent) : '')
        );
        $detail(__('First seen', 'defendersync'), PluginDefendersyncAgent::dateHtml($f['first_seen'] ?? null));
        $detail(__('Last seen', 'defendersync'), PluginDefendersyncAgent::dateHtml($f['last_seen'] ?? null));
        $detail(__('Status changed', 'defendersync'), PluginDefendersyncAgent::dateHtml($f['status_changed_at'] ?? null));

        echo '</div>'; // row

        // Scrubbed launch command (local) or endpoint (remote), full width.
        $target = trim((string) ($isRemote ? ($f['endpoint'] ?? '') : ($f['command_line'] ?? '')));
        if ($target === '') {
            $target = trim((string) (($f['command_line'] ?? '') !== '' ? $f['command_line'] : ($f['endpoint'] ?? '')));
        }
        echo '<div class="mt-3">';
        echo '<div class="text-muted small text-uppercase">'
            . self::esc($isRemote ? __('Endpoint (redacted)', 'defendersync') : __('Launch command (redacted)', 'defendersync'))
            . '</div>';
        echo '<div class="font-monospace text-break">'
            . ($target !== '' ? nl2br(self::esc($target)) : '<span class="text-muted">—</span>')
            . '</div>';
        echo '<div class="small text-muted mt-1">'
            . self::esc(__('Credentials and token-like values are removed before storage; the raw value never leaves the sync.', 'defendersync'))
            . '</div>';
        echo '</div>';

        echo '</div></div>'; // card-body, card

        // ── Same MCP server elsewhere ───────────────────────────────────────
        $this->renderSameMcpElsewhere();

        echo '</div>'; // container
    }

    /**
     * Present rows with the same name and kind (and the same endpoint host for
     * a remote server) whose agent is present, restricted to the user's
     * active entities, at most 200 rows.
     */
    private function renderSameMcpElsewhere(): void
    {
        global $DB;

        $f    = $this->fields;
        $name = (string) ($f['name'] ?? '');
        if (trim($name) === '') {
            return;
        }

        $table      = self::getTable();
        $agentTable = PluginDefendersyncAgent::getTable();
        $kind       = (string) ($f['mcp_kind'] ?? '');

        $where = [
            $table . '.name'     => $name,
            $table . '.mcp_kind' => $kind,
            $table . '.status'   => 'present',
            $table . '.id'       => ['<>', (int) $this->getID()],
            'a.status'           => PluginDefendersyncAgent::PRESENT_STATUSES,
        ];
        if ($kind === 'remote') {
            $where[$table . '.endpoint_host'] = (string) ($f['endpoint_host'] ?? '');
        }
        $where = array_merge($where, getEntitiesRestrictCriteria($table, '', '', false));

        $join = [
            $agentTable . ' AS a' => [
                'ON' => ['a' => 'id', $table => 'plugin_defendersync_agents_id'],
            ],
        ];

        $total = 0;
        $rows  = [];
        try {
            $count = $DB->request([
                'COUNT'      => 'cpt',
                'FROM'       => $table,
                'INNER JOIN' => $join,
                'WHERE'      => $where,
            ])->current();
            $total = (int) ($count['cpt'] ?? 0);

            if ($total > 0) {
                foreach ($DB->request([
                    'SELECT' => [
                        $table . '.id AS mcp_id',
                        $table . '.computers_id',
                        $table . '.redaction',
                        $table . '.last_seen',
                        'a.id AS agent_row_id',
                        'a.name AS agent_name',
                        'a.device_name',
                        'a.account_name',
                        'a.account_domain',
                    ],
                    'FROM'       => $table,
                    'INNER JOIN' => $join,
                    'WHERE'      => $where,
                    'ORDER'      => [$table . '.redaction DESC', $table . '.last_seen DESC'],
                    'LIMIT'      => 200,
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
        echo self::esc(sprintf(__('Same MCP server elsewhere (%d)', 'defendersync'), $total));
        echo '</h3></div>';

        if (empty($rows)) {
            echo '<div class="card-body text-muted">'
                . self::esc(__('No other present agent declares this MCP server in your entities.', 'defendersync'))
                . '</div></div>';
            return;
        }

        echo '<div class="table-responsive">';
        echo '<table class="table table-hover table-striped mb-0">';
        echo '<thead><tr>';
        foreach ([
            Computer::getTypeName(1),
            __('AI agent', 'defendersync'),
            __('Account', 'defendersync'),
            __('Redaction', 'defendersync'),
            __('Last seen', 'defendersync'),
        ] as $th) {
            echo '<th>' . self::esc($th) . '</th>';
        }
        echo '</tr></thead><tbody>';

        foreach ($rows as $r) {
            echo '<tr>';
            echo '<td>' . PluginDefendersyncAgent::computerLink((int) ($r['computers_id'] ?? 0), (string) ($r['device_name'] ?? ''))
                . ' <a href="' . self::esc(self::getFormURLWithID((int) $r['mcp_id'])) . '" title="'
                . self::esc(__('Open this MCP server row', 'defendersync')) . '"><i class="ti ti-plug-connected"></i></a></td>';
            echo '<td>' . PluginDefendersyncAgent::formLinkHtml((int) $r['agent_row_id'], (string) ($r['agent_name'] ?? '')) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::textOrDash(PluginDefendersyncAgent::accountLabel($r)) . '</td>';
            echo '<td>' . self::redactionBadge((int) ($r['redaction'] ?? 0)) . '</td>';
            echo '<td>' . PluginDefendersyncAgent::dateHtml($r['last_seen'] ?? null) . '</td>';
            echo '</tr>';
        }

        echo '</tbody></table></div>';
        if ($total > count($rows)) {
            echo '<div class="card-footer small text-muted">'
                . self::esc(sprintf(__('Showing the first %d of %d rows.', 'defendersync'), count($rows), $total))
                . '</div>';
        }
        echo '</div>'; // card
    }

    // ------------------------------------------------------------------
    // Render helpers (every one escapes its own output)
    // ------------------------------------------------------------------

    public static function kindLabel(string $kind): string
    {
        switch ($kind) {
            case 'local':
                return __('Local', 'defendersync');
            case 'remote':
                return __('Remote', 'defendersync');
            default:
                return $kind !== '' ? $kind : '—';
        }
    }

    /**
     * Redaction badge: 2 = credential removed (red), 1 = token-like value
     * removed (yellow), 0 = a muted dash (or '' when $dashWhenNone is false).
     */
    public static function redactionBadge(int $level, bool $dashWhenNone = true): string
    {
        if ($level >= 2) {
            return '<span class="badge bg-red-lt"><i class="ti ti-key me-1"></i>'
                . self::esc(__('credential removed', 'defendersync')) . '</span>';
        }
        if ($level === 1) {
            return '<span class="badge bg-yellow-lt"><i class="ti ti-eye-off me-1"></i>'
                . self::esc(__('token-like value removed', 'defendersync')) . '</span>';
        }
        return $dashWhenNone ? '<span class="text-muted">—</span>' : '';
    }

    public static function insecureBadge(int $insecure, bool $dashWhenNone = true): string
    {
        if ($insecure === 1) {
            return '<span class="badge bg-orange-lt"><i class="ti ti-lock-open me-1"></i>'
                . self::esc(__('insecure transport', 'defendersync')) . '</span>';
        }
        return $dashWhenNone ? '<span class="text-muted">—</span>' : '';
    }

    public static function statusBadge(string $status): string
    {
        if ($status === 'present') {
            return '<span class="badge bg-green-lt">' . self::esc(__('Present', 'defendersync')) . '</span>';
        }
        if ($status === 'removed') {
            return '<span class="badge bg-secondary-lt">' . self::esc(__('Removed', 'defendersync')) . '</span>';
        }
        return '<span class="badge bg-secondary-lt">'
            . self::esc($status !== '' ? $status : __('Unknown', 'defendersync')) . '</span>';
    }

    /** Escaped link to one MCP row's form page (label falls back to "#id"). */
    public static function formLink(int $id, string $name): string
    {
        $label = trim($name) !== '' ? trim($name) : ('#' . $id);
        if ($id <= 0) {
            return self::esc($label);
        }
        return '<a href="' . self::esc(self::getFormURLWithID($id)) . '">' . self::esc($label) . '</a>';
    }

    /**
     * Scrubbed command (local) or endpoint (remote), truncated to $len with the
     * full stored value in an escaped title tooltip.
     *
     * @param array<string,mixed> $row needs mcp_kind, command_line, endpoint
     */
    public static function targetCell(array $row, int $len = 120): string
    {
        $isRemote = ((string) ($row['mcp_kind'] ?? '')) === 'remote';
        $target   = trim((string) ($isRemote ? ($row['endpoint'] ?? '') : ($row['command_line'] ?? '')));
        if ($target === '') {
            $command = trim((string) ($row['command_line'] ?? ''));
            $target  = $command !== '' ? $command : trim((string) ($row['endpoint'] ?? ''));
        }
        if ($target === '') {
            return '<span class="text-muted">—</span>';
        }
        return '<span class="font-monospace small" title="' . self::esc($target) . '">'
            . self::esc(PluginDefendersyncAgent::truncate($target, $len)) . '</span>';
    }

    private static function esc(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
