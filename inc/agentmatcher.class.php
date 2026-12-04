<?php

/**
 * GLPI Computer <-> Defender AI agent install matcher (since 1.4.0).
 *
 * Used by PluginDefendersyncAgentsync only. load() preloads everything once per
 * run (local tables only, never an API), match() is then pure lookups:
 *   1. machine id   the Defender machine id that the KQL derived from the
 *                   agent's aadDeviceId (DeviceInfo join), looked up in the
 *                   findings sync's own assets table (itemtype Computer);
 *   2. hostname     the agent's reported device name, then the DeviceInfo
 *                   device name, reduced to a short name (DOMAIN\ and the DNS
 *                   suffix stripped, lower-cased) and looked up among the live
 *                   (not deleted, not template) computers.
 * GLPI holds no Entra device id (Computer.uuid is the SMBIOS UUID), so there
 * is no aadDeviceId strategy on the GLPI side.
 *
 * A match is "matched" only when it designates exactly one computer; several
 * candidates give "ambiguous" with no computer (no winner is ever picked).
 * The sticky-link rule (a previous link is kept unless a different unique
 * match or a purge says otherwise) lives in Agentsync::upsertAgent(), which
 * uses computerExists() / entityOf() from here.
 */
final class PluginDefendersyncAgentmatcher
{
    private const MACHINE_ID_RE = '/^[0-9a-f]{40}$/';

    /** @var array<int,int> computer id => entities_id, every non-template computer (trash included) */
    private array $exists = [];

    /** @var array<string|int,list<int>> short host name => live computer ids */
    private array $byShort = [];

    /** @var array<string|int,list<int>> lower-cased Defender machine id => live computer ids */
    private array $byMachine = [];

    private bool $loaded = false;

    /**
     * Preload the computers and the findings sync's machine ids. Throws on a
     * DB error: the caller (Agentsync::run) turns that into a FAILED run with
     * no write, so a half-loaded matcher can never unlink the population.
     */
    public function load(): void
    {
        global $DB;

        $exists    = [];
        $live      = [];
        $byShort   = [];
        $byMachine = [];

        foreach ($DB->request([
            'SELECT' => ['id', 'name', 'entities_id', 'is_deleted'],
            'FROM'   => 'glpi_computers',
            'WHERE'  => ['is_template' => 0],
        ]) as $row) {
            $id = (int) ($row['id'] ?? 0);
            if ($id <= 0) {
                continue;
            }
            $exists[$id] = (int) ($row['entities_id'] ?? 0);
            if ((int) ($row['is_deleted'] ?? 0) === 0) {
                $live[$id] = true;
                $short = self::shortName((string) ($row['name'] ?? ''));
                if ($short !== '') {
                    $byShort[$short][] = $id;
                }
            }
        }

        if ($DB->tableExists('glpi_plugin_defendersync_assets', false)) {
            $seen = [];
            foreach ($DB->request([
                'SELECT'   => ['items_id', 'defender_machine_id'],
                'DISTINCT' => true,
                'FROM'     => 'glpi_plugin_defendersync_assets',
                'WHERE'    => [
                    'itemtype' => 'Computer',
                    'NOT'      => ['defender_machine_id' => ''],
                ],
            ]) as $row) {
                $itemsId   = (int) ($row['items_id'] ?? 0);
                $machineId = strtolower(trim((string) ($row['defender_machine_id'] ?? '')));
                if ($itemsId <= 0 || $machineId === '' || !isset($live[$itemsId])) {
                    continue;
                }
                if (isset($seen[$machineId][$itemsId])) {
                    continue;   // deduplicated
                }
                $seen[$machineId][$itemsId] = true;
                $byMachine[$machineId][]    = $itemsId;
            }
        }

        $this->exists    = $exists;
        $this->byShort   = $byShort;
        $this->byMachine = $byMachine;
        $this->loaded    = true;
    }

    /**
     * Fresh match of one agent install (spec section 5). No side effect.
     *
     * @return array{computers_id:int, entities_id:int, link_status:string, match_method:string}
     */
    public function match(string $mdeDeviceId, string $deviceName, string $mdeDeviceName): array
    {
        if (!$this->loaded) {
            throw new \LogicException('PluginDefendersyncAgentmatcher::match() called before load()');
        }

        // 1. Machine id (only a well-formed 40-hex Defender machine id).
        $machineId = strtolower(trim($mdeDeviceId));
        if (preg_match(self::MACHINE_ID_RE, $machineId) === 1) {
            $hits = $this->byMachine[$machineId] ?? [];
            if (count($hits) === 1) {
                return $this->matched($hits[0], 'machine_id');
            }
            if (count($hits) > 1) {
                // Several computers share the machine id (duplicated CIs): the
                // hostname must single one of them out, otherwise ambiguous.
                $both = array_values(array_intersect($hits, $this->hostnameHits($deviceName, $mdeDeviceName)));
                if (count($both) === 1) {
                    return $this->matched((int) $both[0], 'machine_id');
                }
                return self::result(0, 0, 'ambiguous', 'machine_id');
            }
            // 0 hits (the findings sync does not cover that computer): hostname.
        }

        // 2. Hostname: the first candidate with at least one hit decides.
        foreach ([$deviceName, $mdeDeviceName] as $candidate) {
            $short = self::shortName($candidate);
            if ($short === '') {
                continue;
            }
            $hits = $this->byShort[$short] ?? [];
            if (count($hits) === 1) {
                return $this->matched($hits[0], 'hostname');
            }
            if (count($hits) > 1) {
                return self::result(0, 0, 'ambiguous', 'hostname');
            }
        }

        return self::result(0, 0, 'unmatched', '');
    }

    /** True when the computer row exists (trash included, templates excluded). Used by the sticky link. */
    public function computerExists(int $computersId): bool
    {
        return $computersId > 0 && isset($this->exists[$computersId]);
    }

    /** Entity of the computer, 0 when unknown. */
    public function entityOf(int $computersId): int
    {
        return $computersId > 0 ? (int) ($this->exists[$computersId] ?? 0) : 0;
    }

    /**
     * Short host name used on both sides of the hostname match: printable
     * text, everything up to the last backslash stripped (DOMAIN\host), the
     * part before the first dot kept (FQDN suffix stripped), lower-cased and
     * trimmed. An IP address gives '' (never a host name match).
     */
    public static function shortName(string $host): string
    {
        $s = PluginDefendersyncSecretscrub::text($host, 255);
        if ($s === '') {
            return '';
        }
        if (filter_var($s, FILTER_VALIDATE_IP) !== false) {
            return '';
        }
        $slash = strrpos($s, '\\');
        if ($slash !== false) {
            $s = substr($s, $slash + 1);
        }
        $dot = strpos($s, '.');
        if ($dot !== false) {
            $s = substr($s, 0, $dot);
        }
        return trim(mb_strtolower($s, 'UTF-8'));
    }

    /**
     * Live computer ids of the first hostname candidate that has at least one hit
     * (the same candidate order as step 2 of match()).
     *
     * @return list<int>
     */
    private function hostnameHits(string $deviceName, string $mdeDeviceName): array
    {
        foreach ([$deviceName, $mdeDeviceName] as $candidate) {
            $short = self::shortName($candidate);
            if ($short === '') {
                continue;
            }
            $hits = $this->byShort[$short] ?? [];
            if ($hits !== []) {
                return $hits;
            }
        }
        return [];
    }

    /** @return array{computers_id:int, entities_id:int, link_status:string, match_method:string} */
    private function matched(int $computersId, string $method): array
    {
        return self::result($computersId, $this->entityOf($computersId), 'matched', $method);
    }

    /** @return array{computers_id:int, entities_id:int, link_status:string, match_method:string} */
    private static function result(int $computersId, int $entitiesId, string $linkStatus, string $method): array
    {
        return [
            'computers_id' => $computersId,
            'entities_id'  => $entitiesId,
            'link_status'  => $linkStatus,
            'match_method' => $method,
        ];
    }
}
