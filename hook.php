<?php

/**
 * Install / upgrade / uninstall hooks for DefenderSync.
 */

function plugin_defendersync_install(): bool
{
    /** @var \DBmysql $DB */
    global $DB;

    // Schema changes on existing tables go through GLPI's Migration (each
    // addField / dropField / dropKey / addKey checks existence itself);
    // CREATE TABLE stays a plain statement, as in GLPI core migrations.
    // Data backfills use $DB->update().
    $migration = new Migration(PLUGIN_DEFENDERSYNC_VERSION);

    // ── Fresh install ─────────────────────────────────────────────────────
    if (!$DB->tableExists('glpi_plugin_defendersync_configs')) {
        $DB->doQuery("CREATE TABLE `glpi_plugin_defendersync_configs` (
            `id`                    int unsigned      NOT NULL AUTO_INCREMENT,
            `api_url`               varchar(255)      NOT NULL DEFAULT 'https://api.securitycenter.microsoft.com',
            `tenant_id`             varchar(255)      NOT NULL DEFAULT '',
            `client_id`             varchar(255)      NOT NULL DEFAULT '',
            `client_secret`         text              NOT NULL,
            `ssl_verify`            tinyint(1)        NOT NULL DEFAULT 1,
            `dry_run`               tinyint(1)        NOT NULL DEFAULT 0,
            `review_queue_enabled`  tinyint(1)        NOT NULL DEFAULT 1,
            `sync_enabled`          tinyint(1)        NOT NULL DEFAULT 1,
            `sync_batch_size`       int unsigned      NOT NULL DEFAULT 0,
            `sync_cursor`           int unsigned      NOT NULL DEFAULT 0,
            `sync_itemtypes`        varchar(255)      NOT NULL DEFAULT 'Computer',
            `sync_active_itemtype`  varchar(100)      NOT NULL DEFAULT 'Computer',
            `sync_stall_item`       varchar(120)      NOT NULL DEFAULT '',
            `sync_stall_count`      int unsigned      NOT NULL DEFAULT 0,
            `date_mod`              timestamp         NOT NULL DEFAULT CURRENT_TIMESTAMP
                                             ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`id`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;");

        $DB->insert('glpi_plugin_defendersync_configs', [
            'id'                   => 1,
            'api_url'              => 'https://api.securitycenter.microsoft.com',
            'tenant_id'            => '',
            'client_id'            => '',
            'client_secret'        => '',
            'ssl_verify'           => 1,
            'dry_run'              => 0,
            'review_queue_enabled' => 1,
            'sync_enabled'         => 1,
            'sync_batch_size'      => 0,
            'sync_cursor'          => 0,
            'sync_itemtypes'       => 'Computer',
            'sync_active_itemtype' => 'Computer',
        ]);
    } else {
        // Multi-itemtype findings sync (Computer + NetworkEquipment): which
        // itemtypes are enabled (comma list) and which one the sync_cursor
        // above currently refers to (round-robin across itemtypes when
        // batching — see PluginDefendersyncSync::run()). Default 'Computer'
        // preserves pre-1.1.0 behavior unchanged on upgrade.
        $migration->addField(
            'glpi_plugin_defendersync_configs',
            'sync_itemtypes',
            "varchar(255) NOT NULL DEFAULT 'Computer'",
            ['after' => 'sync_cursor']
        );
        $migration->addField(
            'glpi_plugin_defendersync_configs',
            'sync_active_itemtype',
            "varchar(100) NOT NULL DEFAULT 'Computer'",
            ['after' => 'sync_itemtypes']
        );
    }

    // Poison-item stall counter next to the batching cursor (1.3.0): which item
    // the last runs were circuit-breaker-aborted on (<itemtype>#<id>) and how many runs in a row.
    // Additive; the defaults mean "no stall", i.e. the pre-1.3.0 state.
    $migration->addField(
        'glpi_plugin_defendersync_configs',
        'sync_stall_item',
        "varchar(120) NOT NULL DEFAULT ''",
        ['after' => 'sync_active_itemtype']
    );
    $migration->addField(
        'glpi_plugin_defendersync_configs',
        'sync_stall_count',
        'int unsigned NOT NULL DEFAULT 0',
        ['after' => 'sync_stall_item']
    );
    $migration->migrationOneTable('glpi_plugin_defendersync_configs');

    // ── Per-uninstall-model toggle ─────────────────────────────────────────
    if (!$DB->tableExists('glpi_plugin_defendersync_models')) {
        $DB->doQuery("CREATE TABLE `glpi_plugin_defendersync_models` (
            `id`                         int unsigned NOT NULL AUTO_INCREMENT,
            `plugin_uninstall_models_id` int unsigned NOT NULL,
            `enabled`                    tinyint(1)   NOT NULL DEFAULT 0,
            PRIMARY KEY (`id`),
            UNIQUE KEY `plugin_uninstall_models_id` (`plugin_uninstall_models_id`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;");
    }

    if (!$DB->tableExists('glpi_plugin_defendersync_reviews')) {
        $DB->doQuery("CREATE TABLE `glpi_plugin_defendersync_reviews` (
            `id`            int unsigned NOT NULL AUTO_INCREMENT,
            `computer_name` varchar(255) NOT NULL DEFAULT '',
            `context`       varchar(255) NOT NULL DEFAULT '',
            `status`        varchar(32)  NOT NULL DEFAULT 'pending',
            `machine_ids`   text NULL,
            `date_mod`      timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                            ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`id`),
            KEY `status` (`status`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;");
    }

    // At-most-once approvals (1.3.0): claim_token / claimed_at / result on the
    // review queue, used by PluginDefendersyncDestructiveguard::claim() and
    // settle(). Additive and fieldExists-guarded.
    if (!plugin_defendersync_claim_columns_install($migration)) {
        return false;
    }

    // Synced machine headline cache. Defender machine ids are hex STRINGS
    // (not ints); an unmatched check is a placeholder row with
    // defender_machine_id = ''. riskScore/exposureLevel are Defender enums
    // (None/Informational/Low/Medium/High), stored as strings. Keyed by
    // (itemtype, items_id) — NOT just Computer — so the same cache serves
    // Computer and NetworkEquipment (network devices via Defender's
    // authenticated network scans use the identical /api/machines schema).
    if (!$DB->tableExists('glpi_plugin_defendersync_assets')) {
        $DB->doQuery("CREATE TABLE `glpi_plugin_defendersync_assets` (
            `id`                   int unsigned NOT NULL AUTO_INCREMENT,
            `itemtype`             varchar(100) NOT NULL DEFAULT 'Computer',
            `items_id`             int unsigned NOT NULL,
            `defender_machine_id`  varchar(64)  NOT NULL DEFAULT '',
            `risk_score`           varchar(32)  NOT NULL DEFAULT '',
            `exposure_level`       varchar(32)  NOT NULL DEFAULT '',
            `critical_count`       int unsigned NOT NULL DEFAULT 0,
            `high_count`           int unsigned NOT NULL DEFAULT 0,
            `medium_count`         int unsigned NOT NULL DEFAULT 0,
            `low_count`            int unsigned NOT NULL DEFAULT 0,
            `exploits_count`       int unsigned NOT NULL DEFAULT 0,
            `last_seen`            timestamp    NULL DEFAULT NULL,
            `match_status`         varchar(32)  NOT NULL DEFAULT 'matched',
            `sensor_health_status` varchar(32)  NOT NULL DEFAULT '',
            `onboarding_status`    varchar(32)  NOT NULL DEFAULT '',
            `os_platform`          varchar(64)  NOT NULL DEFAULT '',
            `os_version`           varchar(32)  NOT NULL DEFAULT '',
            `device_value`         varchar(16)  NOT NULL DEFAULT '',
            `agent_version`        varchar(32)  NOT NULL DEFAULT '',
            `machine_tags`         varchar(255) NOT NULL DEFAULT '',
            `defender_av_status`   varchar(32)  NOT NULL DEFAULT '',
            `date_sync`            timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                              ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`id`),
            UNIQUE KEY `item_machine` (`itemtype`, `items_id`, `defender_machine_id`),
            KEY `item` (`itemtype`, `items_id`),
            KEY `defender_machine_id` (`defender_machine_id`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;");
    } else {
        // Device Status fields (healthStatus/onboardingStatus/osPlatform/
        // osVersion/deviceValue) — already present inline in the /api/machines/{id}
        // payload the sync fetches, so this is cache-schema-only, no new API call.
        $assetCols = [
            'sensor_health_status' => ["varchar(32) NOT NULL DEFAULT ''", 'match_status'],
            'onboarding_status'    => ["varchar(32) NOT NULL DEFAULT ''", 'sensor_health_status'],
            'os_platform'          => ["varchar(64) NOT NULL DEFAULT ''", 'onboarding_status'],
            'os_version'           => ["varchar(32) NOT NULL DEFAULT ''", 'os_platform'],
            'device_value'         => ["varchar(16) NOT NULL DEFAULT ''", 'os_version'],
            // Agent version, machine tags, Defender AV status — also inline in the
            // /api/machines/{id} payload the sync already fetches, no new API call.
            'agent_version'        => ["varchar(32) NOT NULL DEFAULT ''", 'device_value'],
            'machine_tags'         => ["varchar(255) NOT NULL DEFAULT ''", 'agent_version'],
            'defender_av_status'   => ["varchar(32) NOT NULL DEFAULT ''", 'machine_tags'],
        ];
        foreach ($assetCols as $col => [$type, $after]) {
            $migration->addField('glpi_plugin_defendersync_assets', $col, $type, ['after' => $after]);
        }
        $migration->migrationOneTable('glpi_plugin_defendersync_assets');

        // Multi-itemtype cache key: computers_id → (itemtype, items_id).
        // Existing rows are all Computer (this table pre-dates NetworkEquipment
        // support), so the backfill is unconditional: itemtype = 'Computer',
        // items_id = computers_id.
        plugin_defendersync_itemtype_key_upgrade(
            $migration,
            'glpi_plugin_defendersync_assets',
            'id',
            'computer_machine',
            'item_machine',
            ['itemtype', 'items_id', 'defender_machine_id']
        );
    }

    // ── Vulnerability catalog + N-N link (3-table model) ──────────────────
    // Catalog: one row per Defender vulnerability (CVE), persisted across
    // syncs. Unlike Nexpose, the Defender per-machine vulnerabilities payload
    // carries the full detail inline, so no extra per-vuln API call is needed.
    if (!$DB->tableExists('glpi_plugin_defendersync_vulnerabilities')) {
        $DB->doQuery("CREATE TABLE `glpi_plugin_defendersync_vulnerabilities` (
            `id`                int unsigned NOT NULL AUTO_INCREMENT,
            `defender_vuln_id`  varchar(255) NOT NULL,
            `cve`               varchar(64)  NOT NULL DEFAULT '',
            `title`             text         NOT NULL,
            `severity`          varchar(32)  NOT NULL DEFAULT '',
            `cvss`              varchar(16)  NOT NULL DEFAULT '',
            `exploitable`       tinyint(1)   NOT NULL DEFAULT 0,
            `published`         date DEFAULT NULL,
            `description`       text DEFAULT NULL,
            `date_mod`          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                        ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`id`),
            UNIQUE KEY `defender_vuln_id` (`defender_vuln_id`),
            KEY `cve` (`cve`),
            KEY `severity` (`severity`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;");
    }

    // N-N: the "Vulnerable Item" — instance state lives HERE (status, proof,
    // first/last seen). Findings absent on a later sync flip to `remediated`,
    // they are never deleted (history preserved). Keyed by (itemtype,
    // items_id) for the same multi-itemtype reason as the assets table above.
    if (!$DB->tableExists('glpi_plugin_defendersync_vulnerabilities_items')) {
        $DB->doQuery("CREATE TABLE `glpi_plugin_defendersync_vulnerabilities_items` (
            `id`                                     int unsigned NOT NULL AUTO_INCREMENT,
            `plugin_defendersync_vulnerabilities_id` int unsigned NOT NULL,
            `itemtype`                               varchar(100) NOT NULL DEFAULT 'Computer',
            `items_id`                               int unsigned NOT NULL,
            `status`                                 varchar(32)  NOT NULL DEFAULT 'vulnerable',
            `proof`                                  text DEFAULT NULL,
            `first_seen`                             timestamp NULL DEFAULT NULL,
            `last_seen`                              timestamp NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `vuln_item` (`plugin_defendersync_vulnerabilities_id`, `itemtype`, `items_id`),
            KEY `item` (`itemtype`, `items_id`),
            KEY `status` (`status`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
          COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;");
    } else {
        // Per-finding detection proof (installed software + fixing KB, from
        // /api/vulnerabilities/machinesVulnerabilities). Guard kept in case a
        // pre-release install exists without the column.
        $migration->addField(
            'glpi_plugin_defendersync_vulnerabilities_items',
            'proof',
            'text DEFAULT NULL',
            ['after' => 'status']
        );
        $migration->migrationOneTable('glpi_plugin_defendersync_vulnerabilities_items');

        // Multi-itemtype: computers_id → (itemtype, items_id). Same
        // unconditional backfill rationale as the assets table.
        plugin_defendersync_itemtype_key_upgrade(
            $migration,
            'glpi_plugin_defendersync_vulnerabilities_items',
            'plugin_defendersync_vulnerabilities_id',
            'vuln_computer',
            'vuln_item',
            ['plugin_defendersync_vulnerabilities_id', 'itemtype', 'items_id']
        );
    }

    // ── Run history (1.3.0): one row per cron pass / manual sync ──────────────
    if (!plugin_defendersync_runs_install()) {
        return false;
    }

    // ── AI agent inventory (1.4.0): 5 config columns + agents / agentmcps ──
    // Additive and re-runnable; the agent sync is off and dry-run is on.
    if (!plugin_defendersync_agents_install($migration)) {
        return false;
    }

    // Flush anything still queued (nothing is expected: every step above
    // runs its own table).
    $migration->executeMigration();

    // ── Plugin right: read-only access to the Defender Security tab ────────
    PluginDefendersyncProfile::install();

    // ── Automatic action (cron): pull Defender findings ────────────────────
    // Registered here so it appears under Setup > Automatic actions. Idempotent:
    // CronTask::register no-ops if the task already exists.
    $cron = new CronTask();
    if (!$cron->getFromDBbyName('PluginDefendersyncSync', PluginDefendersyncSync::CRON_NAME)) {
        CronTask::register(
            'PluginDefendersyncSync',
            PluginDefendersyncSync::CRON_NAME,
            PluginDefendersyncSync::CRON_FREQUENCY,
            [
                'state' => CronTask::STATE_WAITING,
                'mode'  => CronTask::MODE_EXTERNAL,
            ]
        );
    }

    // ── Automatic action (cron): AI agent inventory (1.4.0) ────────────────
    // Literals on purpose: they must equal PluginDefendersyncAgentsync::CRON_NAME
    // / CRON_FREQUENCY. Waiting, but the run does nothing until
    // agent_sync_enabled is ticked in the configuration.
    $cron = new CronTask();
    if (!$cron->getFromDBbyName('PluginDefendersyncAgentsync', 'AgentSync')) {
        CronTask::register(
            'PluginDefendersyncAgentsync',
            'AgentSync',
            DAY_TIMESTAMP,
            [
                'state' => CronTask::STATE_WAITING,
                'mode'  => CronTask::MODE_EXTERNAL,
            ]
        );
    }

    return true;
}

function plugin_defendersync_uninstall(): bool
{
    /** @var \DBmysql $DB */
    global $DB;

    // Remove the plugin right from every profile.
    PluginDefendersyncProfile::uninstall();

    // Remove the automatic action so it doesn't linger in glpi_crontasks.
    $cron = new CronTask();
    if ($cron->getFromDBbyName('PluginDefendersyncSync', PluginDefendersyncSync::CRON_NAME)) {
        $cron->delete(['id' => $cron->getID()]);
    }
    $cron = new CronTask();
    if ($cron->getFromDBbyName('PluginDefendersyncAgentsync', 'AgentSync')) {
        $cron->delete(['id' => $cron->getID()]);
    }

    foreach ([
        'glpi_plugin_defendersync_configs',
        'glpi_plugin_defendersync_models',
        'glpi_plugin_defendersync_reviews',
        'glpi_plugin_defendersync_assets',
        'glpi_plugin_defendersync_vulnerabilities',
        'glpi_plugin_defendersync_vulnerabilities_items',
    ] as $table) {
        $DB->dropTable($table, true);
    }

    plugin_defendersync_runs_uninstall();
    plugin_defendersync_agents_uninstall();

    return true;
}

/**
 * Creates glpi_plugin_defendersync_runs (run history of the cron pass and of
 * manual syncs, see PluginDefendersyncRunhealth), or brings an older copy up
 * to date. Returns false on a DDL failure so the install hook can report it.
 * Raw DDL through $DB->doQuery() inside try / catch (it throws on failure in
 * GLPI 11 and 12); existence checks pass $usecache = false.
 */
function plugin_defendersync_runs_install(): bool
{
    global $DB;

    $table = 'glpi_plugin_defendersync_runs';

    try {
        if (!$DB->tableExists($table, false)) {
            $DB->doQuery(
                "CREATE TABLE `$table` (
                    `id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `job`          VARCHAR(64)  NOT NULL DEFAULT 'sync',
                    `triggered_by` VARCHAR(16)  NOT NULL DEFAULT 'cron',
                    `started_at`   TIMESTAMP NULL DEFAULT NULL,
                    `finished_at`  TIMESTAMP NULL DEFAULT NULL,
                    `outcome`      VARCHAR(16)  NOT NULL DEFAULT 'running',
                    `processed`    INT UNSIGNED NOT NULL DEFAULT 0,
                    `failed`       INT UNSIGNED NOT NULL DEFAULT 0,
                    `skipped`      INT UNSIGNED NOT NULL DEFAULT 0,
                    `error`        VARCHAR(500) NOT NULL DEFAULT '',
                    PRIMARY KEY (`id`),
                    KEY `job_started` (`job`, `started_at`),
                    KEY `job_outcome_finished` (`job`, `outcome`, `finished_at`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                  COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC"
            );
        }
    } catch (\Throwable $e) {
        \Toolbox::logInFile('defendersync', '[install] runs table failed: ' . get_class($e) . "\n", true);
        return false;
    }

    return true;
}

/**
 * Adds the columns DestructiveGuard::claim() / settle() need on the approval
 * queue: claim_token, claimed_at (TIMESTAMP) and a result text for the
 * per-machine outcome shown to administrators. Additive, re-runnable.
 */
function plugin_defendersync_claim_columns_install(Migration $migration): bool
{
    global $DB;

    $table = 'glpi_plugin_defendersync_reviews';

    try {
        if (!$DB->tableExists($table, false)) {
            return true;
        }
        $migration->addField($table, 'claim_token', 'VARCHAR(32) NULL DEFAULT NULL');
        $migration->addField($table, 'claimed_at', 'TIMESTAMP NULL DEFAULT NULL');
        $migration->addField($table, 'result', "VARCHAR(500) NOT NULL DEFAULT ''");
        $migration->migrationOneTable($table);
    } catch (\Throwable $e) {
        \Toolbox::logInFile('defendersync', '[install] claim columns failed: ' . get_class($e) . "\n", true);
        return false;
    }

    return true;
}

/**
 * Pre-1.1.0 upgrade of a Computer-only table (assets, vulnerabilities_items):
 * computers_id becomes (itemtype, items_id). Runs only while computers_id
 * still exists. Every existing row is a Computer, so the backfill copies
 * computers_id into items_id for the rows still at the new column's default.
 *
 * @param string[] $newUniqueFields
 */
function plugin_defendersync_itemtype_key_upgrade(
    Migration $migration,
    string $table,
    string $itemtypeAfter,
    string $oldUnique,
    string $newUnique,
    array $newUniqueFields
): void {
    global $DB;

    if (!$DB->fieldExists($table, 'computers_id', false)) {
        return;
    }

    $migration->addField($table, 'itemtype', "varchar(100) NOT NULL DEFAULT 'Computer'", ['after' => $itemtypeAfter]);
    $migration->addField($table, 'items_id', 'int unsigned NOT NULL DEFAULT 0', ['after' => 'itemtype']);
    $migration->migrationOneTable($table);

    $DB->update(
        $table,
        [
            'itemtype' => 'Computer',
            'items_id' => new \Glpi\DBAL\QueryExpression($DB::quoteName('computers_id')),
        ],
        ['items_id' => 0]
    );

    $migration->dropKey($table, $oldUnique);
    $migration->dropKey($table, 'computers_id');
    $migration->dropField($table, 'computers_id');
    $migration->addKey($table, ['itemtype', 'items_id'], 'item');
    $migration->addKey($table, $newUniqueFields, $newUnique, 'UNIQUE');
    $migration->migrationOneTable($table);
}

/** Uninstall: the runs table is plugin-owned history, safe to drop (the claim columns go with the reviews table). */
function plugin_defendersync_runs_uninstall(): bool
{
    global $DB;

    try {
        $DB->dropTable('glpi_plugin_defendersync_runs', true);
    } catch (\Throwable $e) {
        \Toolbox::logInFile('defendersync', '[uninstall] runs table failed: ' . get_class($e) . "\n", true);
        return false;
    }

    return true;
}

/**
 * AI agent inventory (1.4.0): the 5 agent columns on the configs row, then
 * glpi_plugin_defendersync_agents (one row per Defender AgentId) and
 * glpi_plugin_defendersync_agentmcps (its MCP servers). Purely additive and
 * re-runnable: each column and table is existence-checked with
 * $usecache = false. The AFTER chain follows the order of $cols, keep it.
 * Raw DDL through $DB->doQuery() inside try / catch, no SQL comments in the
 * DDL strings; dates are set from PHP, never from NOW().
 */
function plugin_defendersync_agents_install(Migration $migration): bool
{
    global $DB;

    try {
        $cfg  = 'glpi_plugin_defendersync_configs';
        $cols = [
            'agent_sync_enabled'          => ['tinyint(1) NOT NULL DEFAULT 0', 'sync_stall_count'],
            'agent_absent_dry_run'        => ['tinyint(1) NOT NULL DEFAULT 1', 'agent_sync_enabled'],
            'agent_absent_pending'        => ['int unsigned NOT NULL DEFAULT 0', 'agent_absent_dry_run'],
            'agent_absent_pending_reason' => ["varchar(255) NOT NULL DEFAULT ''", 'agent_absent_pending'],
            'agent_absent_approve_count'  => ['int unsigned NOT NULL DEFAULT 0', 'agent_absent_pending_reason'],
        ];
        foreach ($cols as $col => [$type, $after]) {
            $migration->addField($cfg, $col, $type, ['after' => $after]);
        }
        $migration->migrationOneTable($cfg);

        if (!$DB->tableExists('glpi_plugin_defendersync_agents', false)) {
            $DB->doQuery(
                "CREATE TABLE `glpi_plugin_defendersync_agents` (
                  `id` int unsigned NOT NULL AUTO_INCREMENT,
                  `entities_id` int unsigned NOT NULL DEFAULT 0,
                  `agent_id` varchar(128) NOT NULL,
                  `name` varchar(255) NOT NULL DEFAULT '',
                  `platform` varchar(64) NOT NULL DEFAULT 'LocalAgents',
                  `vendor` varchar(255) NOT NULL DEFAULT '',
                  `version` varchar(100) NOT NULL DEFAULT '',
                  `lifecycle_status` varchar(32) NOT NULL DEFAULT '',
                  `status` varchar(16) NOT NULL DEFAULT 'active',
                  `related_process` varchar(255) NOT NULL DEFAULT '',
                  `untrusted_process` tinyint(1) NOT NULL DEFAULT 0,
                  `auto_approve` tinyint(1) NOT NULL DEFAULT 0,
                  `device_name` varchar(255) NOT NULL DEFAULT '',
                  `aad_device_id` varchar(64) NOT NULL DEFAULT '',
                  `defender_machine_id` varchar(64) NOT NULL DEFAULT '',
                  `account_name` varchar(255) NOT NULL DEFAULT '',
                  `account_domain` varchar(255) NOT NULL DEFAULT '',
                  `account_sid` varchar(190) NOT NULL DEFAULT '',
                  `computers_id` int unsigned NOT NULL DEFAULT 0,
                  `link_status` varchar(16) NOT NULL DEFAULT 'unmatched',
                  `match_method` varchar(16) NOT NULL DEFAULT '',
                  `mcp_count` int unsigned NOT NULL DEFAULT 0,
                  `mcp_local_count` int unsigned NOT NULL DEFAULT 0,
                  `mcp_remote_count` int unsigned NOT NULL DEFAULT 0,
                  `mcp_secret_count` int unsigned NOT NULL DEFAULT 0,
                  `mcp_insecure_count` int unsigned NOT NULL DEFAULT 0,
                  `mcp_list_complete` tinyint(1) NOT NULL DEFAULT 0,
                  `risk_level` varchar(16) NOT NULL DEFAULT 'none',
                  `risk_score` tinyint unsigned NOT NULL DEFAULT 0,
                  `risk_flags` varchar(255) NOT NULL DEFAULT '',
                  `last_reported` timestamp NULL DEFAULT NULL,
                  `last_updated` timestamp NULL DEFAULT NULL,
                  `first_seen` timestamp NULL DEFAULT NULL,
                  `last_seen` timestamp NULL DEFAULT NULL,
                  `status_changed_at` timestamp NULL DEFAULT NULL,
                  `date_mod` timestamp NULL DEFAULT NULL,
                  PRIMARY KEY (`id`),
                  UNIQUE KEY `agent_id` (`agent_id`),
                  KEY `entities_id` (`entities_id`),
                  KEY `computers_id` (`computers_id`),
                  KEY `status` (`status`),
                  KEY `name` (`name`(100)),
                  KEY `vendor` (`vendor`(100)),
                  KEY `risk_score` (`risk_score`),
                  KEY `defender_machine_id` (`defender_machine_id`),
                  KEY `status_changed_at` (`status_changed_at`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC"
            );
        }

        if (!$DB->tableExists('glpi_plugin_defendersync_agentmcps', false)) {
            $DB->doQuery(
                "CREATE TABLE `glpi_plugin_defendersync_agentmcps` (
                  `id` int unsigned NOT NULL AUTO_INCREMENT,
                  `entities_id` int unsigned NOT NULL DEFAULT 0,
                  `plugin_defendersync_agents_id` int unsigned NOT NULL,
                  `computers_id` int unsigned NOT NULL DEFAULT 0,
                  `mcp_key` char(40) NOT NULL,
                  `mcp_kind` varchar(8) NOT NULL DEFAULT 'local',
                  `name` varchar(255) NOT NULL DEFAULT '',
                  `transport` varchar(64) NOT NULL DEFAULT '',
                  `command_line` varchar(1024) NOT NULL DEFAULT '',
                  `endpoint` varchar(1024) NOT NULL DEFAULT '',
                  `endpoint_host` varchar(255) NOT NULL DEFAULT '',
                  `redaction` tinyint unsigned NOT NULL DEFAULT 0,
                  `insecure` tinyint(1) NOT NULL DEFAULT 0,
                  `status` varchar(16) NOT NULL DEFAULT 'present',
                  `first_seen` timestamp NULL DEFAULT NULL,
                  `last_seen` timestamp NULL DEFAULT NULL,
                  `status_changed_at` timestamp NULL DEFAULT NULL,
                  `date_mod` timestamp NULL DEFAULT NULL,
                  PRIMARY KEY (`id`),
                  UNIQUE KEY `agent_mcp` (`plugin_defendersync_agents_id`, `mcp_key`),
                  KEY `entities_id` (`entities_id`),
                  KEY `computers_id` (`computers_id`),
                  KEY `name` (`name`(100)),
                  KEY `endpoint_host` (`endpoint_host`(100)),
                  KEY `status` (`status`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC"
            );
        }
    } catch (\Throwable $e) {
        \Toolbox::logInFile('defendersync', '[install] AI agent tables failed: ' . get_class($e) . "\n", true);
        return false;
    }

    return true;
}

/** Uninstall: the AI agent tables are plugin-owned inventory, safe to drop (the config columns go with the configs table). */
function plugin_defendersync_agents_uninstall(): bool
{
    global $DB;

    try {
        $DB->dropTable('glpi_plugin_defendersync_agentmcps', true);
        $DB->dropTable('glpi_plugin_defendersync_agents', true);
    } catch (\Throwable $e) {
        \Toolbox::logInFile('defendersync', '[uninstall] AI agent tables failed: ' . get_class($e) . "\n", true);
        return false;
    }

    return true;
}
