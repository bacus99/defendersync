<?php

/**
 * Review queue for Defender offboardings that require explicit approval.
 *
 * Statuses: pending -> (approve) processing -> approved | needs_attention;
 * pending -> (reject) rejected; needs_attention -> (retry) pending |
 * (dismiss) dismissed. Since 1.3.0 an approval is an at-most-once action:
 * the row is claimed atomically (PluginDefendersyncDestructiveguard::claim)
 * before the Defender call, so a double click, two administrators or a reload
 * cannot offboard twice. A failed or interrupted approval is never replayed
 * automatically: it lands in needs_attention (visible in the config page list)
 * until an administrator retries or dismisses it.
 *
 * Offboarding is PARKED (PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED = false), so
 * none of this runs in the current build; it is not exercised live.
 */
class PluginDefendersyncReview
{
    public const TABLE = 'glpi_plugin_defendersync_reviews';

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
            'FROM'   => self::TABLE,
            'WHERE'  => ['computer_name' => $computerName, 'status' => 'pending'],
            'LIMIT'  => 1,
        ])->current();
        if ($existing) {
            return;
        }

        $DB->insert(self::TABLE, [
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
            'FROM'   => self::TABLE,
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
     * Every row an administrator has to look at: pending approvals, claims
     * still in progress and approvals that failed or were interrupted
     * (needs_attention), newest first. A claim stuck in processing is flipped
     * to needs_attention first (see flagStuck()). Falls back to the pending
     * rows alone when the claim columns are missing (upgrade not run yet).
     *
     * @return array<int, array{id:int,computer_name:string,context:string,machine_ids:string[],status:string,result:string}>
     */
    public static function getActionable(): array
    {
        global $DB;

        self::flagStuck();

        $items = [];
        try {
            $rows = $DB->request([
                'SELECT' => ['id', 'computer_name', 'context', 'machine_ids', 'status', 'result'],
                'FROM'   => self::TABLE,
                'WHERE'  => ['status' => ['pending', 'processing', 'needs_attention']],
                'ORDER'  => 'id DESC',
            ]);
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
                    'status'        => (string) $row['status'],
                    'result'        => (string) ($row['result'] ?? ''),
                ];
            }
        } catch (\Throwable $e) {
            foreach (self::getPending() as $row) {
                $items[] = $row + ['status' => 'pending', 'result' => ''];
            }
        }

        return $items;
    }

    /**
     * Claims stuck in "processing" for more than 30 minutes go to
     * needs_attention, for a human (never back to pending: a replay could
     * repeat a half-done offboarding). Called from the cron and whenever the
     * config page lists the queue. Returns how many rows were flipped.
     */
    public static function flagStuck(): int
    {
        return PluginDefendersyncDestructiveguard::flagStuck(self::TABLE, 'processing', 'needs_attention');
    }

    /** Rows that need a human: in progress or needs_attention (0 on any error). */
    public static function attentionCount(): int
    {
        return PluginDefendersyncDestructiveguard::attentionCount(self::TABLE, 'processing', 'needs_attention');
    }

    /**
     * Approve, reject, retry or dismiss a review item.
     *
     * approve / reject act on a pending row; retry (needs_attention -> pending)
     * and dismiss (needs_attention -> dismissed) are the administrator's way
     * out of a failed or interrupted approval. An approval claims the row
     * before calling Defender and settles it afterwards: approved, or
     * needs_attention with the per-machine outcome in `result` (the exception
     * is rethrown so the caller still shows the error). A 404 on offboard
     * counts as already gone. Returns false when the row is not in the state
     * the action needs (already handled, or lost the claim race).
     *
     * @throws RuntimeException when unconfigured, or when the Defender call fails.
     */
    public static function handleAction(int $id, string $action): bool
    {
        global $DB;

        $action = strtolower($action);
        if (!in_array($action, ['approve', 'reject', 'retry', 'dismiss'], true)) {
            return false;
        }

        $from = in_array($action, ['retry', 'dismiss'], true) ? 'needs_attention' : 'pending';
        $row = $DB->request([
            'SELECT' => ['id', 'computer_name', 'context', 'machine_ids', 'status'],
            'FROM'   => self::TABLE,
            'WHERE'  => ['id' => $id, 'status' => $from],
            'LIMIT'  => 1,
        ])->current();

        if (!$row) {
            return false;
        }

        if ($action === 'reject') {
            $DB->update(self::TABLE, ['status' => 'rejected'], ['id' => $id, 'status' => 'pending']);
            return true;
        }
        if ($action === 'retry') {
            $DB->update(self::TABLE, ['status' => 'pending', 'result' => ''], ['id' => $id, 'status' => 'needs_attention']);
            return true;
        }
        if ($action === 'dismiss') {
            $DB->update(self::TABLE, ['status' => 'dismissed'], ['id' => $id, 'status' => 'needs_attention']);
            return true;
        }

        $config = PluginDefendersyncConfig::getConfig();
        if (!PluginDefendersyncConfig::isConfigured($config)) {
            throw new RuntimeException('DefenderSync is not configured');
        }

        // Interactive (admin click): one HTTP attempt per call.
        $api = new PluginDefendersyncDefenderapi(
            $config['api_url'],
            $config['tenant_id'],
            $config['client_id'],
            $config['client_secret'],
            (bool) ($config['ssl_verify'] ?? true),
            ['max_attempts' => 1]
        );

        $machineIds = json_decode((string) ($row['machine_ids'] ?? '[]'), true);
        if (!is_array($machineIds)) {
            $machineIds = [];
        }

        // At most once: only the caller that wins the claim calls Defender.
        $token = PluginDefendersyncDestructiveguard::claim(self::TABLE, $id, 'pending', 'processing');
        if ($token === null) {
            return false;
        }

        $context = (string) ($row['context'] ?? '');
        $done    = [];
        try {
            foreach (self::sanitizeIds($machineIds) as $machineId) {
                $api->offboardMachine(
                    $machineId,
                    'GLPI DefenderSync: approved offboarding of ' . (string) $row['computer_name']
                    . ($context !== '' ? " ({$context})" : '')
                );
                $done[] = $machineId;
            }
        } catch (\Throwable $e) {
            PluginDefendersyncDestructiveguard::settle(
                self::TABLE,
                $id,
                $token,
                'processing',
                'needs_attention',
                ['result' => self::resultText(
                    'offboarded: ' . ($done !== [] ? implode(',', $done) : 'none') . ' | failed: ' . $e->getMessage()
                )]
            );
            throw $e;
        }

        PluginDefendersyncDestructiveguard::settle(
            self::TABLE,
            $id,
            $token,
            'processing',
            'approved',
            ['result' => self::resultText(sprintf('offboarded %d machine(s)', count($done)))]
        );

        return true;
    }

    /** Scrubbed, single-line, at most 500 characters: the `result` column is shown to administrators. */
    private static function resultText(string $text): string
    {
        $text = trim((string) preg_replace('/\s+/', ' ', mb_scrub($text)));
        $text = PluginDefendersyncResilienthttp::scrub($text);
        return mb_strlen($text, 'UTF-8') > 500 ? mb_substr($text, 0, 497, 'UTF-8') . '...' : $text;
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
