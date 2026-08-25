<?php

/**
 * Install / upgrade / uninstall hooks for DefenderSync.
 */

function plugin_defendersync_install(): bool
{
    /** @var \DBmysql $DB */
    global $DB;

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
        if (!$DB->fieldExists('glpi_plugin_defendersync_configs', 'sync_itemtypes')) {
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_configs`
                ADD `sync_itemtypes`       varchar(255) NOT NULL DEFAULT 'Computer' AFTER `sync_cursor`,
                ADD `sync_active_itemtype` varchar(100) NOT NULL DEFAULT 'Computer' AFTER `sync_itemtypes`");
        }
    }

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
        if (!$DB->fieldExists('glpi_plugin_defendersync_assets', 'sensor_health_status')) {
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_assets`
                ADD `sensor_health_status` varchar(32) NOT NULL DEFAULT '' AFTER `match_status`,
                ADD `onboarding_status`    varchar(32) NOT NULL DEFAULT '' AFTER `sensor_health_status`,
                ADD `os_platform`          varchar(64) NOT NULL DEFAULT '' AFTER `onboarding_status`,
                ADD `os_version`           varchar(32) NOT NULL DEFAULT '' AFTER `os_platform`,
                ADD `device_value`         varchar(16) NOT NULL DEFAULT '' AFTER `os_version`");
        }

        // Agent version, machine tags, Defender AV status — also inline in the
        // /api/machines/{id} payload the sync already fetches, no new API call.
        if (!$DB->fieldExists('glpi_plugin_defendersync_assets', 'agent_version')) {
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_assets`
                ADD `agent_version`      varchar(32)  NOT NULL DEFAULT '' AFTER `device_value`,
                ADD `machine_tags`       varchar(255) NOT NULL DEFAULT '' AFTER `agent_version`,
                ADD `defender_av_status` varchar(32)  NOT NULL DEFAULT '' AFTER `machine_tags`");
        }

        // Multi-itemtype cache key: computers_id → (itemtype, items_id).
        // Existing rows are all Computer (this table pre-dates NetworkEquipment
        // support), so the backfill is unconditional: itemtype = 'Computer',
        // items_id = computers_id.
        if ($DB->fieldExists('glpi_plugin_defendersync_assets', 'computers_id')) {
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_assets`
                ADD `itemtype` varchar(100) NOT NULL DEFAULT 'Computer' AFTER `id`,
                ADD `items_id` int unsigned NOT NULL DEFAULT 0 AFTER `itemtype`");
            $DB->doQuery("UPDATE `glpi_plugin_defendersync_assets`
                SET `itemtype` = 'Computer', `items_id` = `computers_id`");
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_assets`
                DROP INDEX `computer_machine`,
                DROP INDEX `computers_id`,
                DROP COLUMN `computers_id`,
                ADD UNIQUE KEY `item_machine` (`itemtype`, `items_id`, `defender_machine_id`),
                ADD KEY `item` (`itemtype`, `items_id`)");
        }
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
        if (!$DB->fieldExists('glpi_plugin_defendersync_vulnerabilities_items', 'proof')) {
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_vulnerabilities_items`
                ADD `proof` text DEFAULT NULL AFTER `status`");
        }

        // Multi-itemtype: computers_id → (itemtype, items_id). Same
        // unconditional backfill rationale as the assets table.
        if ($DB->fieldExists('glpi_plugin_defendersync_vulnerabilities_items', 'computers_id')) {
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_vulnerabilities_items`
                ADD `itemtype` varchar(100) NOT NULL DEFAULT 'Computer' AFTER `plugin_defendersync_vulnerabilities_id`,
                ADD `items_id` int unsigned NOT NULL DEFAULT 0 AFTER `itemtype`");
            $DB->doQuery("UPDATE `glpi_plugin_defendersync_vulnerabilities_items`
                SET `itemtype` = 'Computer', `items_id` = `computers_id`");
            $DB->doQuery("ALTER TABLE `glpi_plugin_defendersync_vulnerabilities_items`
                DROP INDEX `vuln_computer`,
                DROP INDEX `computers_id`,
                DROP COLUMN `computers_id`,
                ADD UNIQUE KEY `vuln_item` (`plugin_defendersync_vulnerabilities_id`, `itemtype`, `items_id`),
                ADD KEY `item` (`itemtype`, `items_id`)");
        }
    }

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

    $DB->doQuery("DROP TABLE IF EXISTS `glpi_plugin_defendersync_configs`");
    $DB->doQuery("DROP TABLE IF EXISTS `glpi_plugin_defendersync_models`");
    $DB->doQuery("DROP TABLE IF EXISTS `glpi_plugin_defendersync_reviews`");
    $DB->doQuery("DROP TABLE IF EXISTS `glpi_plugin_defendersync_assets`");
    $DB->doQuery("DROP TABLE IF EXISTS `glpi_plugin_defendersync_vulnerabilities`");
    $DB->doQuery("DROP TABLE IF EXISTS `glpi_plugin_defendersync_vulnerabilities_items`");

    return true;
}
