<?php

/**
 * Triggers Defender machine offboarding when a computer leaves GLPI.
 *
 * Two entry points:
 *
 *  1. onUninstallBefore() — fired by pluginsGLPI/uninstall via the
 *     "plugin_uninstall_before" hook when a computer is RECYCLED. This is the
 *     primary path. The uninstall plugin does not delete the computer, it just
 *     clears its fields, so we read the (still-intact) name here and honour the
 *     per-model "Offboard from Defender" toggle (PluginDefendersyncModelconfig).
 *
 *  2. onPrePurge() — fired by GLPI's PRE_ITEM_PURGE when a computer is purged
 *     directly from the trash (no uninstall model involved). Fallback path,
 *     gated only by the global API configuration.
 *
 * Both resolve the Defender machine by hostname (FQDN domain stripped to match
 * the GLPI short name) and offboard it, unless dry-run is enabled. Failures are
 * logged and surfaced as a non-blocking warning — they never abort the GLPI
 * operation.
 */
class PluginDefendersyncComputerlistener
{
    /**
     * Recycle path — pluginsGLPI/uninstall "plugin_uninstall_before" hook.
     *
     * @param mixed $item The item being uninstalled (Computer, Printer, …).
     */
    public static function onUninstallBefore($item): void
    {
        // Only computers map to Defender machines in this integration.
        if (!($item instanceof Computer) || (int) $item->getID() <= 0) {
            return;
        }

        $name = trim($item->fields['name'] ?? '');

        // The uninstall plugin stamps the model id on the item before firing.
        $modelId = (int) ($item->fields['_uninstall_event'] ?? 0);
        if ($modelId <= 0) {
            self::log($name, 'Recycle: no uninstall model id on item — skipped.');
            return;
        }

        // Per-model opt-in. Destructive action stays default-deny.
        if (!PluginDefendersyncModelconfig::isEnabled($modelId)) {
            self::log($name, "Recycle (model {$modelId}): DefenderSync disabled for this model — skipped.");
            return;
        }

        self::offboardFromDefender($name, "recycle (uninstall model {$modelId})");
    }

    /**
     * Direct-purge fallback — GLPI PRE_ITEM_PURGE on Computer.
     *
     * @param Computer $item The computer about to be purged.
     */
    public static function onPrePurge(Computer $item): void
    {
        if ((int) $item->getID() <= 0) {
            return;
        }
        self::offboardFromDefender(trim($item->fields['name'] ?? ''), 'direct purge');
    }

    // ------------------------------------------------------------------
    // Shared offboarding logic
    // ------------------------------------------------------------------

    /**
     * Resolve and offboard the matching Defender machine(s) for a computer
     * name. Best-effort: never throws to the caller.
     */
    private static function offboardFromDefender(string $computerName, string $context): void
    {
        if ($computerName === '') {
            return;
        }

        $config = PluginDefendersyncConfig::getConfig();
        if (!PluginDefendersyncConfig::isConfigured($config)) {
            self::log($computerName, "{$context}: DefenderSync not configured — skipped.");
            return;
        }

        $api = new PluginDefendersyncDefenderapi(
            $config['api_url'],
            $config['tenant_id'],
            $config['client_id'],
            $config['client_secret'],
            (bool) ($config['ssl_verify'] ?? true),
            ['max_attempts' => 1]   // runs inside a GLPI recycle / purge request: no retry on top of the timeout
        );

        try {
            $machineIds = $api->findMachineIdsByHostname($computerName);

            if (empty($machineIds)) {
                self::log($computerName, "{$context}: no matching Defender machine found — nothing offboarded.");
                return;
            }

            if (!empty($config['dry_run'])) {
                foreach ($machineIds as $machineId) {
                    self::log($computerName, "{$context}: [DRY-RUN] would offboard Defender machine {$machineId}.");
                }
                return;
            }

            if (!empty($config['review_queue_enabled'])) {
                PluginDefendersyncReview::addPending($computerName, $context, $machineIds);
                self::log($computerName, "{$context}: pending approval before offboarding Defender machine(s) " . implode(', ', $machineIds) . ".");
                return;
            }

            foreach ($machineIds as $machineId) {
                $api->offboardMachine($machineId, "GLPI DefenderSync: {$context} of {$computerName}");
                self::log($computerName, "{$context}: offboarded Defender machine {$machineId}.");
            }
        } catch (\Throwable $e) {
            // Best-effort: log + non-blocking warning, never abort the GLPI op.
            self::log($computerName, "{$context}: ERROR: " . $e->getMessage());
            Session::addMessageAfterRedirect(
                __('DefenderSync: ', 'defendersync') . $e->getMessage(),
                false,
                WARNING
            );
        }
    }

    // ------------------------------------------------------------------

    private static function log(string $computerName, string $message): void
    {
        $line = '[DefenderSync] Computer="' . $computerName . '" user="' . self::getCurrentUser() . '" ' . $message;
        // Logging must never break the operation being logged (unwritable log
        // file → PHP warning polluting output / Safe throwable).
        try {
            @Toolbox::logInFile('defendersync', $line . "\n");
        } catch (\Throwable $e) {
            // Swallowed on purpose — see above.
        }
    }

    private static function getCurrentUser(): string
    {
        if (method_exists('Session', 'getLoginUserName')) {
            return (string) Session::getLoginUserName();
        }

        $userId = 0;
        if (method_exists('Session', 'getLoginUserID') && Session::getLoginUserID()) {
            $userId = (int) Session::getLoginUserID();
        } elseif (!empty($_SESSION['glpiID'])) {
            $userId = (int) $_SESSION['glpiID'];
        }

        if ($userId > 0) {
            global $DB;
            $row = $DB->request([
                'SELECT' => ['name'],
                'FROM'   => 'glpi_users',
                'WHERE'  => ['id' => $userId],
                'LIMIT'  => 1,
            ])->current();

            if (!empty($row['name'])) {
                return (string) $row['name'];
            }

            return 'id:' . $userId;
        }

        return 'unknown';
    }
}
