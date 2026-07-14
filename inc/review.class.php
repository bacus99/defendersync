<?php

/**
 * Review queue for Defender offboardings that require explicit approval.
 */
class PluginDefendersyncReview
{
    /**
     * Store a pending approval request for a Defender offboarding.
     *
     * @param string[] $machineIds Defender machine ids (hex strings).
     */
    public static function addPending(string $computerName, string $context, array $machineIds = []): void
    {
        global $DB;

        $computerName = trim($computerName);

        // Don't stack duplicates: if this computer already has a pending review,
        // leave the existing one in place rather than queuing another.
        $existing = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_reviews',
            'WHERE'  => ['computer_name' => $computerName, 'status' => 'pending'],
            'LIMIT'  => 1,
        ])->current();
        if ($existing) {
            return;
        }

        $DB->insert('glpi_plugin_defendersync_reviews', [
            'computer_name' => trim($computerName),
            'context'       => substr(trim($context), 0, 255),
            'status'        => 'pending',
            'machine_ids'   => json_encode(self::sanitizeIds($machineIds), JSON_UNESCAPED_SLASHES),
        ]);
    }

    /**
     * Return all pending review items, newest first.
     *
     * @return array<int, array{id:int,computer_name:string,context:string,machine_ids:string[]}>
     */
    public static function getPending(): array
    {
        global $DB;

        $rows = $DB->request([
            'SELECT' => ['id', 'computer_name', 'context', 'machine_ids'],
            'FROM'   => 'glpi_plugin_defendersync_reviews',
            'WHERE'  => ['status' => 'pending'],
            'ORDER'  => 'id DESC',
        ]);

        $items = [];
        foreach ($rows as $row) {
            $machineIds = json_decode((string) ($row['machine_ids'] ?? '[]'), true);
            if (!is_array($machineIds)) {
                $machineIds = [];
            }

            $items[] = [
                'id'            => (int) $row['id'],
                'computer_name' => (string) $row['computer_name'],
                'context'       => (string) $row['context'],
                'machine_ids'   => self::sanitizeIds($machineIds),
            ];
        }

        return $items;
    }

    /**
     * Approve or reject a pending review item.
     */
    public static function handleAction(int $id, string $action): bool
    {
        global $DB;

        $action = strtolower($action);
        if (!in_array($action, ['approve', 'reject'], true)) {
            return false;
        }

        $row = $DB->request([
            'SELECT' => ['id', 'computer_name', 'context', 'machine_ids', 'status'],
            'FROM'   => 'glpi_plugin_defendersync_reviews',
            'WHERE'  => ['id' => $id, 'status' => 'pending'],
            'LIMIT'  => 1,
        ])->current();

        if (!$row) {
            return false;
        }

        if ($action === 'reject') {
            $DB->update(
                'glpi_plugin_defendersync_reviews',
                ['status' => 'rejected'],
                ['id' => $id]
            );
            return true;
        }

        $config = PluginDefendersyncConfig::getConfig();
        if (!PluginDefendersyncConfig::isConfigured($config)) {
            throw new RuntimeException('DefenderSync is not configured');
        }

        $api = new PluginDefendersyncDefenderapi(
            $config['api_url'],
            $config['tenant_id'],
            $config['client_id'],
            $config['client_secret'],
            (bool) ($config['ssl_verify'] ?? true)
        );

        $machineIds = json_decode((string) ($row['machine_ids'] ?? '[]'), true);
        if (!is_array($machineIds)) {
            $machineIds = [];
        }

        $context = (string) ($row['context'] ?? '');
        foreach (self::sanitizeIds($machineIds) as $machineId) {
            $api->offboardMachine(
                $machineId,
                'GLPI DefenderSync: approved offboarding of ' . (string) $row['computer_name']
                . ($context !== '' ? " ({$context})" : '')
            );
        }

        $DB->update(
            'glpi_plugin_defendersync_reviews',
            ['status' => 'approved'],
            ['id' => $id]
        );

        return true;
    }

    /**
     * Defender machine ids are hex strings — keep only plausible values so a
     * tampered/corrupted JSON payload can't inject arbitrary URL fragments.
     *
     * @return string[]
     */
    private static function sanitizeIds(array $machineIds): array
    {
        $clean = [];
        foreach ($machineIds as $machineId) {
            $machineId = trim((string) $machineId);
            if ($machineId !== '' && preg_match('/^[A-Za-z0-9._-]{1,64}$/', $machineId)) {
                $clean[] = $machineId;
            }
        }
        return array_values(array_unique($clean));
    }
}
