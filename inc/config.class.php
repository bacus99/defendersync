<?php

/**
 * Singleton config row (id = 1) in glpi_plugin_defendersync_configs.
 * The client secret is encrypted at rest with GLPIKey.
 */
class PluginDefendersyncConfig extends CommonDBTM
{
    public static $rightname = 'config';

    /** Never returned by the REST API, even encrypted. */
    public static $undisclosedFields = ['client_secret'];

    public static function getTypeName($nb = 0): string
    {
        return __('DefenderSync', 'defendersync');
    }

    public static function getIcon(): string
    {
        return 'ti ti-shield-check';
    }

    // ------------------------------------------------------------------
    // Tab integration on Setup > General
    // ------------------------------------------------------------------

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0): string
    {
        if ($item instanceof Config) {
            return self::createTabEntry(
                self::getTypeName(),
                0,
                static::class,
                self::getIcon()
            );
        }
        return '';
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0): bool
    {
        if ($item instanceof Config) {
            self::showConfigForm();
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Read
    // ------------------------------------------------------------------

    /**
     * @return array{api_url:string,tenant_id:string,client_id:string,client_secret:string,ssl_verify:bool,dry_run:bool,review_queue_enabled:bool,sync_enabled:bool,sync_batch_size:int,sync_cursor:int,sync_itemtypes:string,sync_active_itemtype:string,agent_sync_enabled:bool,agent_absent_dry_run:bool,agent_absent_pending:int,agent_absent_pending_reason:string,agent_absent_approve_count:int}
     */
    public static function getConfig(): array
    {
        global $DB;

        // No schema checks here: this runs on hot paths (cron per run, listeners
        // per offboard). Columns are created by hook.php install, and the
        // mapping below null-coalesces if one is somehow absent.
        $row = $DB->request([
            'FROM'  => 'glpi_plugin_defendersync_configs',
            'WHERE' => ['id' => 1],
            'LIMIT' => 1,
        ])->current();

        if (!$row) {
            return [
                'api_url' => 'https://api.securitycenter.microsoft.com',
                'tenant_id' => '', 'client_id' => '', 'client_secret' => '',
                'ssl_verify' => true, 'dry_run' => false, 'review_queue_enabled' => true,
                'sync_enabled' => true, 'sync_batch_size' => 0, 'sync_cursor' => 0,
                'sync_itemtypes' => 'Computer', 'sync_active_itemtype' => 'Computer',
                'agent_sync_enabled' => false, 'agent_absent_dry_run' => true,
                'agent_absent_pending' => 0, 'agent_absent_pending_reason' => '',
                'agent_absent_approve_count' => 0,
            ];
        }

        $row['api_url']       = trim((string) ($row['api_url'] ?? '')) !== ''
            ? trim((string) $row['api_url'])
            : 'https://api.securitycenter.microsoft.com';
        $row['client_secret'] = (new GLPIKey())->decrypt($row['client_secret']);
        $row['ssl_verify']    = (bool) ($row['ssl_verify'] ?? true);
        $row['dry_run']       = (bool) ($row['dry_run'] ?? false);
        $row['review_queue_enabled'] = (bool) ($row['review_queue_enabled'] ?? 1);
        $row['sync_enabled']    = (bool) ($row['sync_enabled'] ?? 1);
        $row['sync_batch_size'] = (int) ($row['sync_batch_size'] ?? 0);
        $row['sync_cursor']     = (int) ($row['sync_cursor'] ?? 0);
        $row['sync_itemtypes']  = trim((string) ($row['sync_itemtypes'] ?? '')) !== ''
            ? trim((string) $row['sync_itemtypes'])
            : 'Computer';
        $row['sync_active_itemtype'] = trim((string) ($row['sync_active_itemtype'] ?? '')) !== ''
            ? trim((string) $row['sync_active_itemtype'])
            : 'Computer';

        // AI agent inventory (1.4.0). Dry-run is fail-closed: a missing or
        // unreadable column reads as ON (only an explicit 0 turns it off).
        $row['agent_sync_enabled']          = (bool) ($row['agent_sync_enabled'] ?? 0);
        $row['agent_absent_dry_run']        = !isset($row['agent_absent_dry_run']) || (int) $row['agent_absent_dry_run'] !== 0;
        $row['agent_absent_pending']        = (int) ($row['agent_absent_pending'] ?? 0);
        $row['agent_absent_pending_reason'] = (string) ($row['agent_absent_pending_reason'] ?? '');
        $row['agent_absent_approve_count']  = (int) ($row['agent_absent_approve_count'] ?? 0);

        return $row;
    }

    /**
     * True when the three credential fields required to call the API are set.
     */
    public static function isConfigured(array $config): bool
    {
        return !empty($config['tenant_id'])
            && !empty($config['client_id'])
            && !empty($config['client_secret']);
    }

    // ------------------------------------------------------------------
    // Write
    // ------------------------------------------------------------------

    public static function saveConfig(array $input): void
    {
        global $DB;

        $secret = $input['client_secret'] ?? '';
        if ($secret !== '') {
            $secret = (new GLPIKey())->encrypt($secret);
        } else {
            $existing = $DB->request([
                'SELECT' => ['client_secret'],
                'FROM'   => 'glpi_plugin_defendersync_configs',
                'WHERE'  => ['id' => 1],
            ])->current();
            $secret = $existing['client_secret'] ?? '';
        }

        $apiUrl = trim($input['api_url'] ?? '');
        if ($apiUrl === '') {
            $apiUrl = 'https://api.securitycenter.microsoft.com';
        }

        // Itemtypes enabled for the findings sync: one checkbox per supported
        // itemtype (see PluginDefendersyncSync::SUPPORTED_ITEMTYPES). Falls
        // back to 'Computer' if the admin unchecks everything — the sync
        // would default to that anyway, but store it explicitly so the saved
        // config accurately reflects what actually runs.
        $itemtypes = [];
        if (!empty($input['sync_itemtype_computer'])) {
            $itemtypes[] = 'Computer';
        }
        if (!empty($input['sync_itemtype_networkequipment'])) {
            $itemtypes[] = 'NetworkEquipment';
        }

        $data = [
            'api_url'         => $apiUrl,
            'tenant_id'       => trim($input['tenant_id'] ?? ''),
            'client_id'       => trim($input['client_id'] ?? ''),
            'client_secret'   => $secret,
            'ssl_verify'      => (int) !empty($input['ssl_verify']),
            'sync_enabled'    => (int) !empty($input['sync_enabled']),
            'sync_batch_size' => max(0, (int) ($input['sync_batch_size'] ?? 0)),
            'sync_itemtypes'  => !empty($itemtypes) ? implode(',', $itemtypes) : 'Computer',
        ];

        // Offboarding parked: its checkboxes are not rendered, so the POST
        // carries no value for them — leave the stored settings untouched
        // instead of silently flipping them to 0.
        if (PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED) {
            $data['dry_run']              = (int) !empty($input['dry_run']);
            $data['review_queue_enabled'] = (int) !empty($input['review_queue_enabled']);
        }

        // AI agent inventory (1.4.0): written only when the form sent the key,
        // so a page cached from before the upgrade keeps the stored values.
        // Dry-run is fail-closed: anything but an explicit '0' keeps it ON.
        // agent_absent_pending / _reason / _approve_count are never written
        // here (the agent sync and the one-shot approval own them).
        if (array_key_exists('agent_sync_enabled', $input)) {
            $data['agent_sync_enabled'] = (int) !empty($input['agent_sync_enabled']);
        }
        if (array_key_exists('agent_absent_dry_run', $input)) {
            $data['agent_absent_dry_run'] = (is_scalar($input['agent_absent_dry_run'])
                && (string) $input['agent_absent_dry_run'] === '0') ? 0 : 1;
        }

        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_configs',
            'WHERE'  => ['id' => 1],
            'LIMIT'  => 1,
        ])->current();

        if ($existing) {
            $DB->update('glpi_plugin_defendersync_configs', $data, ['id' => 1]);
        } else {
            $data['id'] = 1;
            $DB->insert('glpi_plugin_defendersync_configs', $data);
        }
    }

    // ------------------------------------------------------------------
    // Display
    // ------------------------------------------------------------------

    public static function showConfigForm(): void
    {
        if (!Session::haveRight('config', UPDATE)) {
            return;
        }

        $config      = self::getConfig();
        // Pending approvals, claims in progress and approvals that failed or
        // were interrupted (needs_attention): the last two must stay visible.
        $reviewItems = PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED
            ? PluginDefendersyncReview::getActionable()
            : [];
        $uid = 'defendersync-cfg-' . mt_rand();

        // Web base for AJAX calls. MUST use getWebDir() — a plugin installed
        // under marketplace/ is not served from /plugins/, so hardcoding the
        // path would 404 the Save/Test/Review actions there.
        $webDir = Plugin::getWebDir('defendersync', true);

        // The tab is rendered inside GLPI's own <form> on Setup > General.
        // A nested <form> is invalid HTML — browsers silently ignore it and
        // GLPI's own Save button stops working.
        // Solution: render plain fields + a button, submit via fetch().
        ?>
        <div class="card" id="<?= htmlspecialchars($uid) ?>">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="<?= self::getIcon() ?> me-2"></i>
                    <?= __('Microsoft Defender for Endpoint', 'defendersync') ?>
                </h3>
            </div>
            <div class="card-body">

                <?php // Run-health banner (escaped inside the helper): the last successful run is stale, or the latest run failed / was aborted. ?>
                <?= PluginDefendersyncSync::runHealthBanner() ?>

                <div class="mb-3">
                    <label class="form-label"><?= __('API URL', 'defendersync') ?></label>
                    <input type="text" class="form-control dfs-field" name="api_url"
                           value="<?= htmlspecialchars($config['api_url']) ?>"
                           placeholder="https://api.securitycenter.microsoft.com">
                    <div class="form-text text-muted">
                        <?= __('Change only for a geo-specific endpoint (api-eu, api-us, api-uk, ...).', 'defendersync') ?>
                    </div>
                </div>

                <div class="mb-3">
                    <label class="form-label"><?= __('Tenant ID', 'defendersync') ?></label>
                    <input type="text" class="form-control dfs-field" name="tenant_id"
                           value="<?= htmlspecialchars($config['tenant_id']) ?>">
                </div>

                <div class="mb-3">
                    <label class="form-label"><?= __('Client ID (application ID)', 'defendersync') ?></label>
                    <input type="text" class="form-control dfs-field" name="client_id"
                           value="<?= htmlspecialchars($config['client_id']) ?>">
                </div>

                <div class="mb-3">
                    <label class="form-label"><?= __('Client secret', 'defendersync') ?></label>
                    <input type="password" class="form-control dfs-field" name="client_secret"
                           placeholder="<?= __('Leave blank to keep existing secret', 'defendersync') ?>">
                    <div class="form-text text-muted">
                        <?= __('Entra app registration with WindowsDefenderATP application permissions Machine.Read.All and Machine.Offboard.', 'defendersync') ?>
                    </div>
                </div>

                <div class="mb-3 form-check">
                    <input type="checkbox" class="form-check-input dfs-check" name="ssl_verify"
                           id="<?= $uid ?>_ssl" value="1" <?= $config['ssl_verify'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="<?= $uid ?>_ssl">
                        <?= __('Verify SSL certificate', 'defendersync') ?>
                    </label>
                </div>

                <?php if (PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED) : ?>
                <div class="mb-3 form-check">
                    <input type="checkbox" class="form-check-input dfs-check" name="dry_run"
                           id="<?= $uid ?>_dry" value="1" <?= $config['dry_run'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="<?= $uid ?>_dry">
                        <?= __('Dry-run mode (log only, do not offboard)', 'defendersync') ?>
                    </label>
                </div>

                <div class="mb-3 form-check">
                    <input type="checkbox" class="form-check-input dfs-check" name="review_queue_enabled"
                           id="<?= $uid ?>_review" value="1" <?= $config['review_queue_enabled'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="<?= $uid ?>_review">
                        <?= __('Enable approval queue before offboarding', 'defendersync') ?>
                    </label>
                </div>
                <?php else : ?>
                <div class="mb-3">
                    <small class="text-muted">
                        <i class="ti ti-player-pause me-1"></i>
                        <?= __('Offboarding is disabled in this build — only the findings sync is active.', 'defendersync') ?>
                    </small>
                </div>
                <?php endif; ?>

                <hr>
                <h4 class="h5"><?= __('Findings sync', 'defendersync') ?></h4>

                <div class="mb-3 form-check">
                    <input type="checkbox" class="form-check-input dfs-check" name="sync_enabled"
                           id="<?= $uid ?>_syncen" value="1" <?= $config['sync_enabled'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="<?= $uid ?>_syncen">
                        <?= __('Enable the scheduled findings sync (cron)', 'defendersync') ?>
                    </label>
                    <div class="form-text text-muted">
                        <?= __('When disabled, the nightly cron does nothing; the per-item "Sync now" button keeps working.', 'defendersync') ?>
                    </div>
                </div>

                <?php $syncItemtypes = array_map('trim', explode(',', $config['sync_itemtypes'])); ?>
                <div class="mb-3">
                    <label class="form-label"><?= __('Sync these itemtypes', 'defendersync') ?></label>
                    <div class="form-check">
                        <input type="checkbox" class="form-check-input dfs-check" name="sync_itemtype_computer"
                               id="<?= $uid ?>_type_computer" value="1"
                               <?= in_array('Computer', $syncItemtypes, true) ? 'checked' : '' ?>>
                        <label class="form-check-label" for="<?= $uid ?>_type_computer">
                            <?= __('Computers', 'defendersync') ?>
                        </label>
                    </div>
                    <div class="form-check">
                        <input type="checkbox" class="form-check-input dfs-check" name="sync_itemtype_networkequipment"
                               id="<?= $uid ?>_type_netequip" value="1"
                               <?= in_array('NetworkEquipment', $syncItemtypes, true) ? 'checked' : '' ?>>
                        <label class="form-check-label" for="<?= $uid ?>_type_netequip">
                            <?= __('Network equipment', 'defendersync') ?>
                        </label>
                    </div>
                    <div class="form-text text-muted">
                        <?= __('Network devices (routers, switches) only appear in Defender if Authenticated network scans (SNMP) are configured on your tenant — otherwise they will consistently show "no match".', 'defendersync') ?>
                    </div>
                </div>

                <div class="mb-3">
                    <label class="form-label" for="<?= $uid ?>_batch">
                        <?= __('Items per cron run (0 = all)', 'defendersync') ?>
                    </label>
                    <input type="number" min="0" class="form-control dfs-field" style="max-width:10rem"
                           name="sync_batch_size" id="<?= $uid ?>_batch"
                           value="<?= (int) $config['sync_batch_size'] ?>">
                    <div class="form-text text-muted">
                        <?= __('With a batch size set, each run works through one itemtype at a time, continuing where the previous run stopped and moving to the next itemtype after a full pass — polite on the API rate limits.', 'defendersync') ?>
                    </div>
                </div>
                <?php if (PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED) : global $CFG_GLPI; ?>
                <div class="mb-3">
                    <small class="text-muted">
                        <?= __('Activate the uninstall task on the templates page:', 'defendersync') ?>
                        <a href="<?= htmlspecialchars(($CFG_GLPI['root_doc'] ?? '') . '/plugins/uninstall/front/model.php') ?>"
                           target="_blank" rel="noopener noreferrer">
                            <?= __('Templates - GLPI', 'defendersync') ?>
                        </a>
                    </small>
                </div>
                <?php endif; ?>

                <?php
                // AI agent inventory (1.4.0): separate job, banner, enable flag and
                // Graph client; the findings sync above is not affected by it.
                $agentState = PluginDefendersyncAgentsync::absentPendingState();
                $agentPending  = (int) ($agentState['pending'] ?? 0);
                $agentReason   = (string) ($agentState['reason'] ?? '');
                $agentApproved = (int) ($agentState['approved'] ?? 0);
                $agentDryRun   = (bool) ($agentState['dry_run'] ?? true);
                ?>
                <hr>
                <h4 class="h5"><i class="ti ti-robot me-1"></i> <?= __('AI agent inventory (Microsoft Graph)', 'defendersync') ?></h4>

                <?php // Run-health banner of the agent_sync job (escaped inside the helper). ?>
                <?= PluginDefendersyncAgentsync::runHealthBanner() ?>

                <div class="mb-3 form-check">
                    <input type="checkbox" class="form-check-input dfs-check" name="agent_sync_enabled"
                           id="<?= $uid ?>_agenten" value="1" <?= $config['agent_sync_enabled'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="<?= $uid ?>_agenten">
                        <?= __('Enable the daily AI agent inventory sync', 'defendersync') ?>
                    </label>
                    <div class="form-text text-muted">
                        <?= __('Reads local AI agents and their MCP servers from the Defender XDR AgentsInfo table (last 30 days) through Microsoft Graph advanced hunting. Uses the tenant / client / secret above; the app registration also needs the Microsoft Graph application permission ThreatHunting.Read.All with admin consent (read access to all advanced hunting tables) and Defender for Endpoint Plan 2 (included in Microsoft 365 E5). A missing permission fails only this sync, never the findings sync. MCP launch commands are redacted before storage; agent instructions are never read.', 'defendersync') ?>
                    </div>
                    <div class="form-text text-muted">
                        <?= __('Local AI agent discovery is documented by Microsoft for Windows client devices (Defender Antivirus platform 4.18.26090.9 or later) and macOS (Defender for Endpoint 101.26072.0017 or later). It is not confirmed for Windows Server, and Linux is not covered.', 'defendersync') ?>
                    </div>
                </div>

                <div class="mb-3 form-check">
                    <input type="checkbox" class="form-check-input dfs-check" name="agent_absent_dry_run"
                           id="<?= $uid ?>_agentdry" value="1" <?= $config['agent_absent_dry_run'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="<?= $uid ?>_agentdry">
                        <?= __('Dry run: only log agents that would be marked absent', 'defendersync') ?>
                    </label>
                    <div class="form-text text-muted">
                        <?= __('Agents missing from the 30-day answer whose last Defender record is older than 29 days are marked absent only when this is off, the previous agent sync was healthy, and no more than 25 % of present agents (from 5 up) and never all of them would change.', 'defendersync') ?>
                    </div>
                </div>

                <?php if ($agentPending > 0 && $agentReason === 'dry-run') : ?>
                    <div class="alert alert-info py-2" role="alert">
                        <?= htmlspecialchars(sprintf(__('Dry run: %d agent(s) would be marked absent at the last run.', 'defendersync'), $agentPending)) ?>
                    </div>
                <?php elseif ($agentPending > 0) : ?>
                    <div class="alert alert-warning py-2" role="alert">
                        <div>
                            <?= htmlspecialchars(sprintf(__('The last agent sync refused to mark %d agent(s) absent: %s', 'defendersync'), $agentPending, $agentReason)) ?>
                        </div>
                        <?php if (!$agentDryRun) : ?>
                            <button type="button" class="btn btn-sm btn-warning mt-2"
                                    id="<?= $uid ?>_agentapprove" data-count="<?= $agentPending ?>">
                                <i class="ti ti-check me-1"></i><?= htmlspecialchars(sprintf(__('Approve marking %d agent(s) absent once', 'defendersync'), $agentPending)) ?>
                            </button>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>
                <?php if ($agentApproved > 0) : ?>
                    <div class="mb-3">
                        <small class="text-muted">
                            <?= htmlspecialchars(sprintf(__('Approval recorded for %d agent(s); applied at the next agent sync if the count still matches, dropped unused if that run cannot evaluate it.', 'defendersync'), $agentApproved)) ?>
                        </small>
                    </div>
                <?php endif; ?>

                <?php if (Session::haveRight('plugin_defendersync_agent', READ)) : ?>
                <div class="mb-3">
                    <small class="text-muted">
                        <i class="ti ti-robot me-1"></i>
                        <a href="<?= htmlspecialchars($webDir . '/front/agent.php') ?>">
                            <?= __('Open the AI agent inventory', 'defendersync') ?>
                        </a>
                    </small>
                </div>
                <?php endif; ?>

            </div>

            <?php if (!empty($reviewItems)) : ?>
            <div class="card-body border-top">
                <h4 class="h5 mb-3"><?= __('Pending approvals', 'defendersync') ?></h4>
                <?php $attention = PluginDefendersyncReview::attentionCount(); ?>
                <?php if ($attention > 0) : ?>
                    <div class="alert alert-warning py-2" role="alert">
                        <?= htmlspecialchars(sprintf(__('%d offboarding approval(s) in progress or needing attention.', 'defendersync'), $attention)) ?>
                    </div>
                <?php endif; ?>
                <div class="list-group">
                    <input type="hidden" id="<?= $uid ?>_review_csrf" value="<?= Session::getNewCSRFToken() ?>">
                    <?php foreach ($reviewItems as $item) : ?>
                        <?php $reviewStatus = (string) ($item['status'] ?? 'pending'); ?>
                        <div class="list-group-item d-flex justify-content-between align-items-start gap-3">
                            <div>
                                <div class="fw-semibold"><?= htmlspecialchars($item['computer_name']) ?></div>
                                <div class="small text-muted"><?= htmlspecialchars($item['context']) ?></div>
                                <?php if (!empty($item['machine_ids'])) : ?>
                                    <div class="small text-muted">IDs: <?= htmlspecialchars(implode(', ', $item['machine_ids'])) ?></div>
                                <?php endif; ?>
                                <?php if ($reviewStatus === 'processing') : ?>
                                    <div class="small text-warning"><?= __('Offboarding in progress. If it stays here for more than 30 minutes it moves to "needs attention".', 'defendersync') ?></div>
                                <?php elseif ($reviewStatus === 'needs_attention') : ?>
                                    <div class="small text-danger">
                                        <?= __('Needs attention: the offboarding failed or was interrupted. Check the Defender console before retrying.', 'defendersync') ?>
                                        <?php if (($item['result'] ?? '') !== '') : ?>
                                            <br><?= htmlspecialchars((string) $item['result']) ?>
                                        <?php endif; ?>
                                    </div>
                                <?php endif; ?>
                            </div>
                            <div class="btn-group btn-group-sm">
                                <?php if ($reviewStatus === 'pending') : ?>
                                <button type="button"
                                        class="btn btn-success review-action"
                                        data-review-action="approve"
                                        data-review-id="<?= (int) $item['id'] ?>">
                                    <?= __('Approve', 'defendersync') ?>
                                </button>
                                <button type="button"
                                        class="btn btn-outline-secondary review-action"
                                        data-review-action="reject"
                                        data-review-id="<?= (int) $item['id'] ?>">
                                    <?= __('Reject', 'defendersync') ?>
                                </button>
                                <?php elseif ($reviewStatus === 'needs_attention') : ?>
                                <button type="button"
                                        class="btn btn-outline-primary review-action"
                                        data-review-action="retry"
                                        data-review-id="<?= (int) $item['id'] ?>">
                                    <?= __('Retry', 'defendersync') ?>
                                </button>
                                <button type="button"
                                        class="btn btn-outline-secondary review-action"
                                        data-review-action="dismiss"
                                        data-review-id="<?= (int) $item['id'] ?>">
                                    <?= __('Dismiss', 'defendersync') ?>
                                </button>
                                <?php endif; ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
            <?php endif; ?>

            <div class="card-footer d-flex justify-content-between align-items-center">
                <span class="text-muted small">
                    <?= __('Logs:', 'defendersync') ?> <?= htmlspecialchars(GLPI_LOG_DIR . '/defendersync.log') ?>
                </span>
                <div class="d-flex gap-2">
                    <button type="button" class="btn btn-outline-secondary" id="<?= $uid ?>_validate">
                        <i class="ti ti-plug-connected me-1"></i><?= __('Test connection', 'defendersync') ?>
                    </button>
                    <button type="button" class="btn btn-outline-secondary" id="<?= $uid ?>_agentvalidate">
                        <i class="ti ti-robot me-1"></i><?= __('Test AI agent access', 'defendersync') ?>
                    </button>
                    <button type="button" class="btn btn-primary" id="<?= $uid ?>_save">
                        <i class="ti ti-device-floppy me-1"></i><?= __('Save') ?>
                    </button>
                </div>
            </div>
        </div>

        <?php
        // Printed through Html::scriptBlock() so GLPI adds its CSP nonce.
        ob_start();
        ?>
        function parseAjaxResponse(response) {
            return response.text().then(function (text) {
                if (!text) {
                    return { ok: false, error: 'Empty response from server' };
                }

                try {
                    return JSON.parse(text);
                } catch (e) {
                    return {
                        ok: false,
                        error: text.replace(/\s+/g, ' ').trim().slice(0, 400)
                    };
                }
            });
        }

        // Server text (error messages can carry a proxy / captive-portal body
        // snippet) is HTML-escaped before it reaches a toast.
        function dfsEsc(s) {
            var d = document.createElement('div');
            d.textContent = String(s);
            return d.innerHTML;
        }

        document.querySelectorAll('.review-action').forEach(function (button) {
            button.addEventListener('click', function () {
                var action = this.getAttribute('data-review-action');
                var reviewId = this.getAttribute('data-review-id');
                var csrfToken = document.getElementById(<?= json_encode($uid . '_review_csrf') ?>).value || '';
                var form = document.createElement('form');
                form.method = 'post';
                form.action = <?= json_encode($webDir) ?> + '/ajax/review.php';

                var addField = function (name, value) {
                    var input = document.createElement('input');
                    input.type = 'hidden';
                    input.name = name;
                    input.value = value;
                    form.appendChild(input);
                };

                addField('review_action', action);
                addField('review_id', reviewId);
                addField('_glpi_csrf_token', csrfToken);

                document.body.appendChild(form);
                form.submit();
            });
        });

        document.getElementById(<?= json_encode($uid . '_validate') ?>).addEventListener('click', function () {
            var card = document.getElementById(<?= json_encode($uid) ?>);
            var url  = <?= json_encode($webDir) ?> + '/ajax/validate.php';
            var fd   = new FormData();
            var csrfToken = typeof getAjaxCsrfToken === 'function' ? getAjaxCsrfToken() : '';

            if (csrfToken) {
                fd.append('_glpi_csrf_token', csrfToken);
            }

            card.querySelectorAll('.dfs-field').forEach(function (el) {
                fd.append(el.name, el.value);
            });
            card.querySelectorAll('.dfs-check').forEach(function (el) {
                fd.append(el.name, el.checked ? '1' : '0');
            });

            fetch(url, {
                method: 'POST',
                body: fd,
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json',
                    'X-Glpi-Csrf-Token': csrfToken
                }
            })
                .then(parseAjaxResponse)
                .then(function (json) {
                    if (json.ok) {
                        glpi_toast_info(dfsEsc(json.message || <?= json_encode(__('Defender API access validated successfully', 'defendersync')) ?>));
                    } else {
                        glpi_toast_error(<?= json_encode(__('Test failed: ', 'defendersync')) ?> + dfsEsc(json.error || ''));
                    }
                })
                .catch(function (e) {
                    glpi_toast_error(<?= json_encode(__('Test failed — check server logs.', 'defendersync')) ?>);
                    console.error('DefenderSync validation error:', e);
                });
        });

        // AI agent inventory (1.4.0): Test AI agent access (Microsoft Graph), nothing is saved.
        document.getElementById(<?= json_encode($uid . '_agentvalidate') ?>).addEventListener('click', function () {
            var card = document.getElementById(<?= json_encode($uid) ?>);
            var url  = <?= json_encode($webDir) ?> + '/ajax/agentvalidate.php';
            var fd   = new FormData();
            var csrfToken = typeof getAjaxCsrfToken === 'function' ? getAjaxCsrfToken() : '';

            if (csrfToken) {
                fd.append('_glpi_csrf_token', csrfToken);
            }

            card.querySelectorAll('.dfs-field').forEach(function (el) {
                fd.append(el.name, el.value);
            });
            card.querySelectorAll('.dfs-check').forEach(function (el) {
                fd.append(el.name, el.checked ? '1' : '0');
            });

            fetch(url, {
                method: 'POST',
                body: fd,
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json',
                    'X-Glpi-Csrf-Token': csrfToken
                }
            })
                .then(parseAjaxResponse)
                .then(function (json) {
                    if (json.ok) {
                        glpi_toast_info(dfsEsc(json.message || <?= json_encode(__('Microsoft Graph access validated', 'defendersync')) ?>));
                    } else {
                        glpi_toast_error(<?= json_encode(__('Test failed: ', 'defendersync')) ?> + dfsEsc(json.error || ''));
                    }
                })
                .catch(function (e) {
                    glpi_toast_error(<?= json_encode(__('Test failed — check server logs.', 'defendersync')) ?>);
                    console.error('DefenderSync AI agent validation error:', e);
                });
        });

        // AI agent inventory (1.4.0): one-shot approval of a refused absent marking.
        (function () {
            var approveButton = document.getElementById(<?= json_encode($uid . '_agentapprove') ?>);
            if (!approveButton) {
                return;
            }
            approveButton.addEventListener('click', function () {
                var count = this.getAttribute('data-count') || '';
                if (!window.confirm(<?= json_encode(__('Approve marking these AI agents absent once, at the next agent sync?', 'defendersync')) ?>)) {
                    return;
                }
                var url = <?= json_encode($webDir) ?> + '/ajax/agentapprove.php';
                var fd  = new FormData();
                var csrfToken = typeof getAjaxCsrfToken === 'function' ? getAjaxCsrfToken() : '';

                fd.append('count', count);
                if (csrfToken) {
                    fd.append('_glpi_csrf_token', csrfToken);
                }

                approveButton.disabled = true;
                fetch(url, {
                    method: 'POST',
                    body: fd,
                    credentials: 'same-origin',
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest',
                        'Accept': 'application/json',
                        'X-Glpi-Csrf-Token': csrfToken
                    }
                })
                    .then(parseAjaxResponse)
                    .then(function (json) {
                        if (json.ok) {
                            glpi_toast_info(dfsEsc(json.message || ''));
                            window.setTimeout(function () { location.reload(); }, 1500);
                        } else {
                            approveButton.disabled = false;
                            glpi_toast_error(<?= json_encode(__('Approval failed: ', 'defendersync')) ?> + dfsEsc(json.error || ''));
                        }
                    })
                    .catch(function (e) {
                        approveButton.disabled = false;
                        glpi_toast_error(<?= json_encode(__('Approval failed — check server logs.', 'defendersync')) ?>);
                        console.error('DefenderSync AI agent approval error:', e);
                    });
            });
        })();

        document.getElementById(<?= json_encode($uid . '_save') ?>).addEventListener('click', function () {
            var card = document.getElementById(<?= json_encode($uid) ?>);
            var url  = <?= json_encode($webDir) ?> + '/ajax/save.php';
            var fd   = new FormData();
            var csrfToken = typeof getAjaxCsrfToken === 'function' ? getAjaxCsrfToken() : '';

            fd.append('update', '1');
            if (csrfToken) {
                fd.append('_glpi_csrf_token', csrfToken);
            }

            card.querySelectorAll('.dfs-field').forEach(function (el) {
                fd.append(el.name, el.value);
            });
            card.querySelectorAll('.dfs-check').forEach(function (el) {
                fd.append(el.name, el.checked ? '1' : '0');
            });

            fetch(url, {
                method: 'POST',
                body: fd,
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json',
                    'X-Glpi-Csrf-Token': csrfToken
                }
            })
                .then(parseAjaxResponse)
                .then(function (json) {
                    if (json.ok) {
                        glpi_toast_info(<?= json_encode(__('Configuration updated successfully', 'defendersync')) ?>);
                    } else {
                        glpi_toast_error(<?= json_encode(__('Save failed: ', 'defendersync')) ?> + dfsEsc(json.error || ''));
                    }
                })
                .catch(function (e) {
                    glpi_toast_error(<?= json_encode(__('Save failed — check server logs.', 'defendersync')) ?>);
                    console.error('DefenderSync save error:', e);
                });
        });
        <?php
        echo Html::scriptBlock((string) ob_get_clean());
    }
}
