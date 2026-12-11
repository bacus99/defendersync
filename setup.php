<?php

/**
 * DefenderSync — GLPI plugin
 * Offboards a computer from Microsoft Defender for Endpoint when it is
 * recycled/purged in GLPI, and syncs per-machine vulnerability findings from
 * the Defender API via a daily cron. Since 1.4.0 a second daily cron
 * inventories local AI agents and their MCP servers from the Defender XDR
 * AgentsInfo table (Microsoft Graph advanced hunting).
 *
 * @version 1.4.1
 * @license GPL-3.0-or-later
 */

use Glpi\Plugin\Hooks;

define('PLUGIN_DEFENDERSYNC_VERSION',          '1.4.1');
define('PLUGIN_DEFENDERSYNC_MIN_GLPI_VERSION', '11.0.0');
define('PLUGIN_DEFENDERSYNC_MAX_GLPI_VERSION', '11.99.99');

// PARKED: machine offboarding is not permitted on every Defender tenant yet, so
// the whole removal side (recycle/purge listeners, per-model toggle, approval
// queue UI) is disabled behind this flag. Only the findings sync is active.
// Flip to true to restore it — code, tables and endpoints are all still there.
define('PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED', false);

// ---------------------------------------------------------------------------
// Registration hooks called by GLPI
// ---------------------------------------------------------------------------

function plugin_init_defendersync(): void
{
    /** @var array $PLUGIN_HOOKS */
    global $PLUGIN_HOOKS;

    // Literal key, not Hooks::CSRF_COMPLIANT: GLPI 12 removed that
    // constant, and referencing it is a fatal at plugin load (it
    // surfaces as the misleading "function plugin_<slug>_install is
    // missing"). GLPI 11 and 12 both read the string key identically.
    $PLUGIN_HOOKS['csrf_compliant']['defendersync'] = true;

    // Tab on Setup > General (Config item) — Defender API connection settings.
    Plugin::registerClass('PluginDefendersyncConfig', ['addtabon' => ['Config']]);

    // "Defender Security" tab — view of the Defender findings cached by the
    // sync. Registered on every itemtype the sync supports (see
    // PluginDefendersyncSync::SUPPORTED_ITEMTYPES); gated by the plugin's own
    // READ right.
    Plugin::registerClass('PluginDefendersyncSecurity', [
        'addtabon' => array_keys(PluginDefendersyncSync::SUPPORTED_ITEMTYPES),
    ]);

    // "DefenderSync" tab on Profiles — grant the read-only findings right without
    // handing out the catch-all `config` right.
    Plugin::registerClass('PluginDefendersyncProfile', ['addtabon' => ['Profile']]);

    // Global vulnerability list (searchable itemtype, reverse view). Menu entry
    // under Assets; pages gated by the plugin_defendersync_vulnerability right.
    Plugin::registerClass('PluginDefendersyncVulnerability');

    // AI agent inventory (1.4.0): searchable agent and MCP server itemtypes
    // (Assets menu) and an "AI agents" tab on Computer. All three are gated by
    // the plugin_defendersync_agent right (PluginDefendersyncProfile::RIGHT_AGENT).
    Plugin::registerClass('PluginDefendersyncAgent');
    Plugin::registerClass('PluginDefendersyncAgentmcp');
    Plugin::registerClass('PluginDefendersyncAgenttab', ['addtabon' => ['Computer']]);

    // VERIFY (V1) on the GLPI 11 server that Html::generateMenuSession() loops
    // an array value here. Fallback if it does not: 'assets' =>
    // 'PluginDefendersyncVulnerability' alone; the agent pages stay reachable
    // through the cross-link buttons.
    $PLUGIN_HOOKS['menu_toadd']['defendersync'] = [
        'assets' => ['PluginDefendersyncVulnerability', 'PluginDefendersyncAgent', 'PluginDefendersyncAgentmcp'],
    ];

    // --- Offboarding hooks (PARKED — see PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED)
    if (PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED) {
        // --- Recycle via pluginsGLPI/uninstall -----------------------------
        // The uninstall plugin does NOT purge/delete the computer on recycle —
        // it update()s it with cleared fields. So PRE_ITEM_PURGE never fires on
        // a recycle. The uninstall plugin instead fires its own
        // "plugin_uninstall_before" hook while the computer name is still
        // intact; the item carries the model id in
        // $item->fields['_uninstall_event']. (Verified against
        // pluginsGLPI/uninstall inc/uninstall.class.php.)
        //
        // MUST be keyed by itemtype: doHook() is called with the item OBJECT,
        // so GLPI 11 dispatches via $PLUGIN_HOOKS[$name][$plugin][$itemtype]
        // (the "apply hook only for the item" branch in Plugin::doHook). A flat
        // string registration is silently skipped for object params. (Verified
        // against glpi-project/glpi src/Plugin.php::doHook.)
        $PLUGIN_HOOKS['plugin_uninstall_before']['defendersync'] = [
            'Computer' => ['PluginDefendersyncComputerlistener', 'onUninstallBefore'],
        ];

        // --- Per-model "Offboard from Defender" toggle on the uninstall model
        // form. Inject a switch into the PluginUninstallModel form. It saves
        // immediately on toggle via ajax/savemodel.php — NOT via the model's
        // Save button: CommonDBTM::update() only fires ITEM_UPDATE when a real
        // DB column changes, and our toggle is a non-column setting, so the
        // item-hook path would never persist it. (Verified against glpi
        // src/CommonDBTM.php::update.)
        $PLUGIN_HOOKS['post_item_form']['defendersync'] =
            'PluginDefendersyncModelconfig::showOnModelForm';

        // --- Direct GLPI purge (fallback, no uninstall model involved) ------
        // Covers a computer purged straight from GLPI's trash. No per-model
        // gate applies here — only the global API configuration.
        $PLUGIN_HOOKS[Hooks::PRE_ITEM_PURGE]['defendersync'] = [
            'Computer' => ['PluginDefendersyncComputerlistener', 'onPrePurge'],
        ];
    }

    // Both syncs run as GLPI automatic actions (CronTask), registered in
    // hook.php on install: the Defender findings sync ("Sync", dispatched as
    // PluginDefendersyncSync::cronSync()) and, since 1.4.0, the AI agent
    // inventory ("AgentSync", dispatched as
    // PluginDefendersyncAgentsync::cronAgentSync()). They are NOT
    // $PLUGIN_HOOKS['cron'] entries — GLPI has no such hook; cron tasks live in
    // glpi_crontasks.

    // Auto-load our classes
    spl_autoload_register(static function (string $class): void {
        $map = [
            'PluginDefendersyncConfig'           => __DIR__ . '/inc/config.class.php',
            'PluginDefendersyncDefenderapi'      => __DIR__ . '/inc/defenderapi.class.php',
            'PluginDefendersyncComputerlistener' => __DIR__ . '/inc/computerlistener.class.php',
            'PluginDefendersyncModelconfig'      => __DIR__ . '/inc/modelconfig.class.php',
            'PluginDefendersyncReview'           => __DIR__ . '/inc/review.class.php',
            'PluginDefendersyncSync'             => __DIR__ . '/inc/sync.class.php',
            'PluginDefendersyncSecurity'         => __DIR__ . '/inc/security.class.php',
            'PluginDefendersyncProfile'          => __DIR__ . '/inc/profile.class.php',
            'PluginDefendersyncExposure'         => __DIR__ . '/inc/exposure.class.php',
            'PluginDefendersyncVulnerability'    => __DIR__ . '/inc/vulnerability.class.php',
            // AI agent inventory (1.4.0)
            'PluginDefendersyncEntratoken'       => __DIR__ . '/inc/entratoken.class.php',
            'PluginDefendersyncGraphapi'         => __DIR__ . '/inc/graphapi.class.php',
            'PluginDefendersyncSecretscrub'      => __DIR__ . '/inc/secretscrub.class.php',
            'PluginDefendersyncAgentmatcher'     => __DIR__ . '/inc/agentmatcher.class.php',
            'PluginDefendersyncAgentsync'        => __DIR__ . '/inc/agentsync.class.php',
            'PluginDefendersyncAgent'            => __DIR__ . '/inc/agent.class.php',
            'PluginDefendersyncAgentmcp'         => __DIR__ . '/inc/agentmcp.class.php',
            'PluginDefendersyncAgenttab'         => __DIR__ . '/inc/agenttab.class.php',
            // Sync-resilience helpers (copies of GLPI-Shared/templates/sync-resilience,
            // template version 1.2.0). The four HTTP classes live in one file.
            'PluginDefendersyncRunhealth'              => __DIR__ . '/inc/runhealth.class.php',
            'PluginDefendersyncResilienthttp'          => __DIR__ . '/inc/resilienthttp.class.php',
            'PluginDefendersyncResilienthttpresponse'  => __DIR__ . '/inc/resilienthttp.class.php',
            'PluginDefendersyncRunabortedexception'    => __DIR__ . '/inc/resilienthttp.class.php',
            'PluginDefendersyncPermanentauthexception' => __DIR__ . '/inc/resilienthttp.class.php',
            'PluginDefendersyncDestructiveguard'       => __DIR__ . '/inc/destructiveguard.class.php',
        ];
        if (isset($map[$class])) {
            require_once $map[$class];
        }
    });
}

function plugin_version_defendersync(): array
{
    return [
        'name'         => 'DefenderSync',
        'version'      => PLUGIN_DEFENDERSYNC_VERSION,
        'author'       => 'Christian Bernard',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => 'https://github.com/bacus99/defendersync',
        // Every script goes through Html::scriptBlock() (CSP nonce), no inline
        // event handler (read by GLPI >= 11.0.15).
        'csp_compliant' => true,
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_DEFENDERSYNC_MIN_GLPI_VERSION,
                'max' => PLUGIN_DEFENDERSYNC_MAX_GLPI_VERSION,
            ],
        ],
    ];
}

function plugin_defendersync_check_prerequisites(): bool
{
    if (version_compare(GLPI_VERSION, PLUGIN_DEFENDERSYNC_MIN_GLPI_VERSION, 'lt')) {
        echo 'This plugin requires GLPI ' . PLUGIN_DEFENDERSYNC_MIN_GLPI_VERSION . ' or higher.';
        return false;
    }
    if (!extension_loaded('curl')) {
        echo 'This plugin requires the PHP cURL extension.';
        return false;
    }
    return true;
}

function plugin_defendersync_check_config(): bool
{
    return true;
}
