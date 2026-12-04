<?php

/**
 * Cron-driven AI agent inventory sync (since 1.4.0).
 *
 * Reads the local AI agents and their MCP servers from the Defender XDR
 * AgentsInfo table through Microsoft Graph advanced hunting
 * (POST /v1.0/security/runHuntingQuery, one query per run, see buildQuery()),
 * and caches them in glpi_plugin_defendersync_agents / _agentmcps. Page
 * renders never call the API.
 *
 * Isolated from the findings sync on purpose: its own CronTask (AgentSync),
 * run job (agent_sync), enable flag, banner and HTTP client (so its own
 * circuit breaker). PluginDefendersyncSync and PluginDefendersyncDefenderapi
 * are not touched and never build a Graph client.
 *
 * Write gates (spec section 6.5):
 *  - agent insert / update, link, MCP upsert: only from a shape-valid,
 *    untruncated, count-checked answer (validateAnswer() runs before any write);
 *  - MCP present -> removed (per agent, per kind): the kind's list known and
 *    complete, the agent present, and the run-health guard (acceptPartial);
 *  - agent present -> absent (the only population-wide write): age
 *    pre-filter, complete run, non-empty answer, run-health guard without
 *    acceptPartial, then Destructiveguard::preview() (25 % from 5 up, never the
 *    whole population, dry-run by default, one-shot approve_count);
 *  - retention purge: age only, own try/catch, log only.
 *
 * Logs carry counts, agent#<id> labels and exception classes only: never an
 * agent name, account, SID, device name, command, endpoint, the KQL or a body.
 */
class PluginDefendersyncAgentsync
{
    /** GLPI cron task name (dispatched as cronAgentSync()). Must equal the hook.php literal. */
    const CRON_NAME      = 'AgentSync';
    /** Default run frequency: once per day. Must equal the hook.php literal. */
    const CRON_FREQUENCY = DAY_TIMESTAMP;

    /** Run-health job name. Never 'sync' (that is the findings sync). */
    const RUN_JOB = 'agent_sync';

    /**
     * A 'running' row older than this is a run that never finished: 3 h, more
     * than 2 x the 200 s Graph timeout plus up to 20 000 row writes, less than
     * the cron frequency. Same value in begin(), the banner and every guard.
     */
    const RUN_STUCK_AFTER = 10800;

    /** FLOOR of the staleness window only: always call runMaxAge(). */
    const RUN_MAX_AGE = 172800;

    /** Agent installs per answer. The KQL takes ROW_LIMIT + 1 rows: one extra row proves truncation. */
    const ROW_LIMIT = 20000;

    /**
     * The answer must carry the ExpectedRows self-check (spec U13). Switch to
     * false only with the fallback query variant B, after a recorded tenant
     * test logged in CLAUDE.md.
     */
    const EXPECTED_ROWS_REQUIRED = true;

    /** Absence: only agents whose last Defender record is older than this many days. */
    const ABSENT_AFTER_DAYS   = 29;
    const ABSENT_MAX_RATIO    = 0.25;
    const ABSENT_MIN_AFFECTED = 5;

    /** MCP entries per list and per agent. Must equal McpCap in the KQL. */
    const MCP_CAP = 25;

    /** Days a retired agent (uninstalled / deleted / absent) or a removed MCP row is kept as history. */
    const RETENTION_DAYS = 90;

    /** Accepted (lower-cased) Defender AgentId. */
    const KEY_RE = '/^[a-z0-9][a-z0-9._:{}-]{0,127}$/';

    /** The 24 projected aliases of buildQuery(), lower-cased (Graphapi lower-cases schema names and row keys). */
    const PROJECTED = [
        'agentkey', 'displayname', 'agentplatform', 'agentversion', 'lifecycle', 'lastreported',
        'sourceupdated', 'vendor', 'relatedprocess', 'trustedprocess', 'autoapprove', 'devicename',
        'aaddeviceid', 'accountname', 'accountdomain', 'accountsid', 'localmcptotal', 'remotemcptotal',
        'localmcpsjson', 'remotemcpsjson', 'mdedeviceid', 'mdedevicename', 'mdedevicecount', 'expectedrows',
    ];

    private const AGENTS_TABLE  = 'glpi_plugin_defendersync_agents';
    private const MCPS_TABLE    = 'glpi_plugin_defendersync_agentmcps';
    private const CONFIG_TABLE  = 'glpi_plugin_defendersync_configs';
    private const CHUNK         = 500;
    private const PURGE_BATCHES = 20;

    // ------------------------------------------------------------------ per-run state (reset at the top of run())

    /** Per-process cache of runMaxAge(); reset at the top of every run(). */
    private static ?int $runMaxAgeCache = null;

    /** True once the MCP child-sweep health verdict is known for this run. */
    private static bool $childSweepChecked = false;

    /** The child-sweep refusal reason for this run, or null when allowed. */
    private static ?string $childSweepRefusal = null;

    /** True once the child-sweep refusal line was logged for this run. */
    private static bool $childSweepWarned = false;

    /** Writes skipped by the run-health or ratio guard in this run (summary line). */
    private static int $guardSkipped = 0;

    private static int $malformed        = 0;
    private static int $matched          = 0;
    private static int $kept             = 0;
    private static int $ambiguous        = 0;
    private static int $unmatched        = 0;
    private static int $byMachine        = 0;
    private static int $byHost           = 0;
    private static int $new              = 0;
    private static int $statusChanged    = 0;
    private static int $removedBySource  = 0;
    private static int $unknownLifecycle = 0;
    private static int $unknownFlags     = 0;
    private static int $mcpPresent       = 0;
    private static int $mcpRemoved       = 0;
    private static int $mcpSecret        = 0;
    private static int $mcpUnknownLists  = 0;

    // ------------------------------------------------------------------ cron entry points

    /** Description shown in Setup > Automatic actions. */
    public static function cronInfo(string $name): array
    {
        if ($name === self::CRON_NAME) {
            return ['description' => __('Pull the local AI agent inventory from Defender XDR (Microsoft Graph)', 'defendersync')];
        }
        return [];
    }

    /**
     * GLPI cron entry point, dispatched as cron<CRON_NAME>(). Returns 1 when at
     * least one agent row was stored, 0 otherwise, failed and aborted runs
     * included: those are recorded in the runs table and shown by the banner.
     * NOT Runhealth::cronReturn() (a negative return may count as a task error
     * on GLPI 12, same choice as the findings sync). run() never throws past here.
     */
    public static function cronAgentSync(CronTask $task): int
    {
        try {
            $volume = self::run();
        } catch (\Throwable $e) {
            self::log('Agent cron FAILED outside the run record: ' . get_class($e));
            $volume = 0;
        }
        $task->addVolume($volume);
        return $volume > 0 ? 1 : 0;
    }

    /**
     * One AI agent sync. Returns the number of agent rows stored (processed).
     *
     * The early returns (job disabled, tables missing) record no run row. Once
     * the run has begun, every path closes it with finish(), a missing
     * credential included (FAILED, so the banner of an enabled job says why).
     */
    public static function run(): int
    {
        global $DB;

        self::resetRunState();

        $config = PluginDefendersyncConfig::getConfig();
        if (empty($config['agent_sync_enabled'])) {
            self::log('AI agent sync disabled, nothing to do.');
            return 0;
        }
        if (!$DB->tableExists(self::AGENTS_TABLE, false) || !$DB->tableExists(self::MCPS_TABLE, false)) {
            self::log('AI agent sync skipped: the AI agent tables are missing (update the plugin from Setup > Plugins).');
            return 0;
        }

        self::log('AI agent sync started.');
        $runId = PluginDefendersyncRunhealth::begin(self::RUN_JOB, 'cron', self::RUN_STUCK_AFTER);

        $counts     = ['processed' => 0, 'failed' => 0, 'skipped' => 0];
        $outcome    = PluginDefendersyncRunhealth::OUTCOME_FAILED;
        $error      = '';
        $queryOk    = false;
        $rowsRead   = 0;
        $absentNote = 'n/a';

        try {
            $api = self::buildGraphApi($config);
        } catch (\Throwable $e) {
            $api   = null;
            $error = 'Microsoft Graph client could not be built: ' . get_class($e);
            self::log('AI agent sync FAILED: ' . $error . '.');
            self::dropAbsentDecision('the run failed');
            PluginDefendersyncRunhealth::finish($runId, PluginDefendersyncRunhealth::OUTCOME_FAILED, $counts, $error);
            PluginDefendersyncRunhealth::prune();
            return 0;
        }
        if ($api === null) {
            $error = 'Entra credentials not configured (tenant / client / secret)';
            self::log('AI agent sync FAILED: ' . $error . '.');
            self::dropAbsentDecision('the run failed');
            PluginDefendersyncRunhealth::finish($runId, PluginDefendersyncRunhealth::OUTCOME_FAILED, $counts, $error);
            PluginDefendersyncRunhealth::prune();
            return 0;
        }

        try {
            // Query and validate BEFORE any write.
            $answer   = $api->runHuntingQuery(self::buildQuery());
            $rows     = self::validateAnswer($answer);
            unset($answer);
            $queryOk  = true;
            $rowsRead = count($rows);

            // Matcher preload: a throw fails the run with no write.
            $matcher = new PluginDefendersyncAgentmatcher();
            $matcher->load();

            // Known present population, read before any write (absence step).
            $knownPresent = self::loadKnownPresent();

            $now     = date('Y-m-d H:i:s');
            $seen    = [];
            $records = [];
            foreach ($rows as $row) {
                $rec = is_array($row) ? self::normalizeRow($row) : null;
                if ($rec === null) {
                    $counts['failed']++;
                    self::$malformed++;
                    continue;
                }
                if (mb_strtolower($rec['platform'], 'UTF-8') !== 'localagents') {
                    $counts['skipped']++;
                    continue;
                }
                $records[$rec['agent_id']] = $rec;
                $seen[$rec['agent_id']]    = true;
            }
            unset($rows);

            $existing = self::loadExisting(array_map('strval', array_keys($records)));

            foreach ($records as $key => $rec) {
                try {
                    $r = self::upsertAgent($rec, $existing[$key] ?? null, $matcher, $now);
                    self::syncMcps($r['id'], $rec, $r['computers_id'], $r['entities_id'], $api, $now);
                    self::recomputeRisk($r['id']);
                    $counts['processed']++;
                } catch (PluginDefendersyncRunabortedexception | PluginDefendersyncPermanentauthexception $e) {
                    throw $e;
                } catch (\Throwable $e) {
                    $counts['failed']++;
                    self::log('AI agent row could not be stored: ' . get_class($e));   // never row content
                }
            }

            // A valid empty answer is a success with 0 processed: the absence
            // step refuses to act on it (whole population / empty answer).
            $outcome = PluginDefendersyncRunhealth::outcomeFor($counts);

            // Fail-closed by design: one row whose AgentId fails KEY_RE counts as
            // failed / malformed, so this run (and, through acceptPartial =
            // false, the next one) never marks agents absent while Defender
            // keeps returning it (Known, not changed: revisit once the real
            // AgentId format is confirmed on the tenant).
            $complete   = $queryOk && self::$malformed === 0 && $counts['failed'] === 0 && !$api->tripped();
            $absentNote = self::markAbsent($api, $knownPresent, $seen, $complete, $rowsRead, $config, $now);
        } catch (PluginDefendersyncRunabortedexception $e) {
            $outcome    = PluginDefendersyncRunhealth::OUTCOME_ABORTED;
            $error      = $e->getMessage();
            $absentNote = 'skipped (run did not complete)';
            self::log('AI agent sync ABORTED: ' . self::trimError($error));
            self::dropAbsentDecision('the run did not complete');
        } catch (PluginDefendersyncPermanentauthexception $e) {
            // 401, 403 (missing ThreatHunting.Read.All: the message names it) or
            // a rejected token request: permanent, not retried.
            $outcome    = PluginDefendersyncRunhealth::OUTCOME_FAILED;
            $error      = $e->getMessage();
            $absentNote = 'skipped (run did not complete)';
            self::log('AI agent sync FAILED (permanent auth): ' . self::trimError($error));
            self::dropAbsentDecision('the run failed');
        } catch (\Throwable $e) {
            $outcome    = PluginDefendersyncRunhealth::OUTCOME_FAILED;
            // Until the answer is validated, only the Graph client (scrubbed
            // texts) and validateAnswer() (alias names and counts) can throw,
            // and their message is kept. Afterwards the failure comes from a DB
            // step (matcher preload, loadKnownPresent, loadExisting, absent
            // marking) whose message may hold SQL with Defender AgentIds: class
            // name only, in the log and in the runs table (spec section 7.4).
            $error      = $queryOk ? get_class($e) : get_class($e) . ': ' . $e->getMessage();
            $absentNote = 'skipped (run did not complete)';
            self::log('AI agent sync FAILED: ' . self::trimError($error));
            self::dropAbsentDecision('the run failed');
        }

        // Retention purge: only once a valid answer was read; never changes the outcome.
        if ($queryOk) {
            try {
                self::purgeRetired();
            } catch (\Throwable $e) {
                self::log('Purge failed: ' . get_class($e));
            }
        }

        self::log(sprintf(
            'AI agent sync finished: %d row(s) returned, %d stored (%d new, %d status change(s), %d removed by Defender), %d failed (%d malformed), %d skipped; '
            . 'links %d matched (%d machine id, %d hostname), %d kept, %d ambiguous, %d unmatched; %d unknown lifecycle, %d unknown flag(s); '
            . 'MCP %d present, %d removed, %d secret(s) redacted, %d list(s) unknown; absent: %s. Outcome: %s.%s',
            $rowsRead,
            $counts['processed'],
            self::$new,
            self::$statusChanged,
            self::$removedBySource,
            $counts['failed'],
            self::$malformed,
            $counts['skipped'],
            self::$matched,
            self::$byMachine,
            self::$byHost,
            self::$kept,
            self::$ambiguous,
            self::$unmatched,
            self::$unknownLifecycle,
            self::$unknownFlags,
            self::$mcpPresent,
            self::$mcpRemoved,
            self::$mcpSecret,
            self::$mcpUnknownLists,
            $absentNote,
            $outcome,
            self::$guardSkipped > 0 ? sprintf(' %d write(s) skipped by the run-health or ratio guard.', self::$guardSkipped) : ''
        ));

        PluginDefendersyncRunhealth::finish($runId, $outcome, $counts, $error);
        PluginDefendersyncRunhealth::prune();

        return $counts['processed'];
    }

    // ------------------------------------------------------------------ public helpers (UI, config, Exposure)

    /**
     * Effective staleness window in seconds, shared by the banner, the
     * Exposure API and every guard call: max(RUN_MAX_AGE, 2 x the configured
     * frequency of the AgentSync task). Cached per process, reset at the top
     * of run(). Never throws.
     */
    public static function runMaxAge(): int
    {
        if (self::$runMaxAgeCache !== null) {
            return self::$runMaxAgeCache;
        }
        $age = self::RUN_MAX_AGE;
        try {
            $cron = new CronTask();
            if ($cron->getFromDBbyName(self::class, self::CRON_NAME)) {
                $frequency = (int) ($cron->fields['frequency'] ?? 0);
                if ($frequency > 0) {
                    $age = max($age, 2 * $frequency);
                }
            }
        } catch (\Throwable $e) {
            // keep the floor
        }
        return self::$runMaxAgeCache = $age;
    }

    /**
     * Run-health banner of the AI agent sync (config section, agent lists and
     * forms, Computer tab). Detail line for config UPDATE holders only; hidden
     * while the job is disabled. Never throws.
     */
    public static function runHealthBanner(): string
    {
        try {
            return PluginDefendersyncRunhealth::banner(
                self::RUN_JOB,
                self::runMaxAge(),
                'DefenderSync AI agents',
                self::RUN_STUCK_AFTER,
                true,
                (bool) Session::haveRight('config', UPDATE),
                self::isEnabled()
            );
        } catch (\Throwable $e) {
            return '';
        }
    }

    /** agent_sync_enabled straight from the config row (narrow read); false on any error or a missing column. */
    public static function isEnabled(): bool
    {
        global $DB;
        try {
            foreach ($DB->request([
                'SELECT' => ['agent_sync_enabled'],
                'FROM'   => self::CONFIG_TABLE,
                'WHERE'  => ['id' => 1],
                'LIMIT'  => 1,
            ]) as $row) {
                return (int) ($row['agent_sync_enabled'] ?? 0) !== 0;
            }
        } catch (\Throwable $e) {
            // fall through
        }
        return false;
    }

    /** True when the agent_sync job has ever finished success or partial. False on any error. */
    public static function hasEverSucceeded(): bool
    {
        try {
            return PluginDefendersyncRunhealth::lastSuccess(self::RUN_JOB, true) !== null;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * The one advanced hunting query of a run (spec section 1.2, verbatim).
     * The only substitution is {TAKE} = ROW_LIMIT + 1; no user or config value
     * is ever interpolated. Never logged.
     */
    public static function buildQuery(): string
    {
        $kql = <<<'KQL'
let Lookback = 30d;
let McpCap = 25;
let Base = AgentsInfo
    | where Timestamp > ago(Lookback)
    | where Platform =~ "LocalAgents"
    | extend AgentKey = tolower(tostring(AgentId))
    | where isnotempty(AgentKey);
let Expected = toscalar(Base | distinct AgentKey | count);
let Latest = materialize(Base
    | summarize arg_max(Timestamp, *) by AgentKey
    | extend M = todynamic(RawAgentInfo).localAgentMetadata
    | extend AadKey = tolower(tostring(M.aadDeviceId)),
             DisplayName = coalesce(tostring(column_ifexists("Name", "")), tostring(column_ifexists("AgentName", ""))));
let LocalM = Latest
    | where array_length(M.localMcps) > 0
    | mv-expand with_itemindex = I L = M.localMcps
    | where I < McpCap
    | summarize LocalMcps = make_list(bag_pack(
        "name", substring(tostring(L.name), 0, 255),
        "transportType", substring(tostring(L.transportType), 0, 64),
        "commandName", substring(tostring(L.commandName), 0, 1024)), McpCap) by AgentKey;
let RemoteM = Latest
    | where array_length(todynamic(McpServers)) > 0
    | mv-expand with_itemindex = I S = todynamic(McpServers)
    | where I < McpCap
    | summarize RemoteMcps = make_list(bag_pack(
        "name", substring(tostring(S.name), 0, 255),
        "type", substring(tostring(S.type), 0, 64),
        "endpoint", substring(tostring(S.endpoint), 0, 1024)), McpCap) by AgentKey;
let AadKeys = Latest | where isnotempty(AadKey) | distinct AadKey;
let Dev = DeviceInfo
    | where Timestamp > ago(Lookback) and isnotempty(AadDeviceId)
    | extend AadKey = tolower(tostring(AadDeviceId))
    | where AadKey in (AadKeys)
    | summarize arg_max(Timestamp, DeviceId, DeviceName), MdeDeviceCount = dcount(DeviceId) by AadKey
    | project AadKey, MdeDeviceId = tolower(tostring(DeviceId)), MdeDeviceName = tostring(DeviceName), MdeDeviceCount;
Latest
| join kind=leftouter LocalM on AgentKey
| join kind=leftouter RemoteM on AgentKey
| join kind=leftouter Dev on AadKey
| project
    AgentKey,
    DisplayName    = substring(DisplayName, 0, 255),
    AgentPlatform  = tostring(Platform),
    AgentVersion   = substring(tostring(Version), 0, 100),
    Lifecycle      = tostring(LifecycleStatus),
    LastReported   = Timestamp,
    SourceUpdated  = LastUpdatedDateTime,
    Vendor         = substring(tostring(M.vendor), 0, 255),
    RelatedProcess = substring(tostring(M.relatedProcess), 0, 255),
    TrustedProcess = tostring(M.trustedProcess),
    AutoApprove    = tostring(M.autoApprove),
    DeviceName     = substring(tostring(M.deviceName), 0, 255),
    AadDeviceId    = AadKey,
    AccountName    = substring(tostring(M.accountName), 0, 255),
    AccountDomain  = substring(tostring(M.accountDomain), 0, 255),
    AccountSid     = substring(tostring(M.accountSid), 0, 190),
    LocalMcpTotal  = array_length(M.localMcps),
    RemoteMcpTotal = array_length(todynamic(McpServers)),
    LocalMcpsJson  = tostring(LocalMcps),
    RemoteMcpsJson = tostring(RemoteMcps),
    MdeDeviceId, MdeDeviceName, MdeDeviceCount,
    ExpectedRows   = Expected
| order by AgentKey asc
| take {TAKE}
KQL;

        return str_replace('{TAKE}', (string) (self::ROW_LIMIT + 1), $kql);
    }

    /**
     * State of the absent-marking decision of the last run, for the config
     * section (narrow read). Zeros and dry_run = true on any error.
     *
     * @return array{pending:int, reason:string, approved:int, dry_run:bool}
     */
    public static function absentPendingState(): array
    {
        global $DB;
        $out = ['pending' => 0, 'reason' => '', 'approved' => 0, 'dry_run' => true];
        try {
            foreach ($DB->request([
                'SELECT' => ['agent_absent_pending', 'agent_absent_pending_reason', 'agent_absent_approve_count', 'agent_absent_dry_run'],
                'FROM'   => self::CONFIG_TABLE,
                'WHERE'  => ['id' => 1],
                'LIMIT'  => 1,
            ]) as $row) {
                $out = [
                    'pending'  => max(0, (int) ($row['agent_absent_pending'] ?? 0)),
                    'reason'   => (string) ($row['agent_absent_pending_reason'] ?? ''),
                    'approved' => max(0, (int) ($row['agent_absent_approve_count'] ?? 0)),
                    // fail closed: only an explicit 0 turns dry-run off
                    'dry_run'  => !isset($row['agent_absent_dry_run']) || (int) $row['agent_absent_dry_run'] !== 0,
                ];
                break;
            }
        } catch (\Throwable $e) {
            return ['pending' => 0, 'reason' => '', 'approved' => 0, 'dry_run' => true];
        }
        return $out;
    }

    /**
     * One-shot administrator approval of a refused absent marking (the
     * approve_count path of Destructiveguard::preview()). Recorded only when
     * the last run refused exactly $count agents for a guard reason (not
     * dry-run) and dry-run is off. The next run uses it once and clears it,
     * whatever its verdict; a next run that cannot evaluate it (skipped
     * before the preview, or failed) drops it unused. A different candidate
     * count is not covered.
     */
    public static function approveAbsentOnce(int $count): bool
    {
        global $DB;
        try {
            $st = self::absentPendingState();
            if ($count <= 0
                || $st['pending'] <= 0
                || $st['pending'] !== $count
                || $st['reason'] === ''
                || $st['reason'] === 'dry-run'
                || $st['dry_run']) {
                return false;
            }
            $DB->update(self::CONFIG_TABLE, ['agent_absent_approve_count' => $count], ['id' => 1]);
        } catch (\Throwable $e) {
            self::log('[guard] AI agent absent approval could not be recorded: ' . get_class($e));
            return false;
        }
        self::log('[guard] administrator (user #' . (int) Session::getLoginUserID() . ') approved marking ' . $count . ' AI agent(s) absent once');
        return true;
    }

    // ------------------------------------------------------------------ run steps

    private static function resetRunState(): void
    {
        self::$runMaxAgeCache    = null;
        self::$childSweepChecked = false;
        self::$childSweepRefusal = null;
        self::$childSweepWarned  = false;
        self::$guardSkipped      = 0;
        self::$malformed         = 0;
        self::$matched           = 0;
        self::$kept              = 0;
        self::$ambiguous         = 0;
        self::$unmatched         = 0;
        self::$byMachine         = 0;
        self::$byHost            = 0;
        self::$new               = 0;
        self::$statusChanged     = 0;
        self::$removedBySource   = 0;
        self::$unknownLifecycle  = 0;
        self::$unknownFlags      = 0;
        self::$mcpPresent        = 0;
        self::$mcpRemoved        = 0;
        self::$mcpSecret         = 0;
        self::$mcpUnknownLists   = 0;
    }

    /** Graph client from the stored config, or null when the Entra credentials are not set. One client (one breaker) per run. */
    private static function buildGraphApi(array $config): ?PluginDefendersyncGraphapi
    {
        if (!PluginDefendersyncConfig::isConfigured($config)) {
            return null;
        }
        return new PluginDefendersyncGraphapi(
            (string) $config['tenant_id'],
            (string) $config['client_id'],
            (string) $config['client_secret'],
            (bool) ($config['ssl_verify'] ?? true)
        );
    }

    /**
     * Validate the whole answer before any write (spec section 6.1 step 6).
     * Every failure is a RuntimeException carrying alias names and counts only.
     *
     * @param array{schema?: mixed, rows?: mixed} $answer
     * @return list<array<string,mixed>>
     */
    private static function validateAnswer(array $answer): array
    {
        $schema = $answer['schema'] ?? null;
        $rows   = $answer['rows'] ?? null;
        if (!is_array($schema) || !is_array($rows) || !array_is_list($rows)) {
            throw new \RuntimeException('answer shape invalid: no schema or row list');
        }

        $names = [];
        foreach ($schema as $name) {
            if (is_string($name)) {
                $names[mb_strtolower($name, 'UTF-8')] = true;
            }
        }
        $missing = [];
        foreach (self::PROJECTED as $alias) {
            if (!isset($names[$alias])) {
                $missing[] = $alias;
            }
        }
        if ($missing !== []) {
            throw new \RuntimeException('answer schema changed: missing ' . implode(', ', $missing));
        }

        $truncated = sprintf('list truncated: more than %d agent installs (raise ROW_LIMIT or add paging)', self::ROW_LIMIT);
        $n = count($rows);
        if ($n > self::ROW_LIMIT) {
            throw new \RuntimeException($truncated);
        }

        if ($n > 0) {
            if (!is_array($rows[0])) {
                throw new \RuntimeException('answer holds a non-object row');
            }
            $exp = $rows[0]['expectedrows'] ?? null;
            if (!is_numeric($exp)) {
                if (self::EXPECTED_ROWS_REQUIRED) {
                    throw new \RuntimeException('answer has no ExpectedRows value');
                }
            } else {
                if ((int) $exp > self::ROW_LIMIT) {
                    throw new \RuntimeException($truncated);
                }
                if ((int) $exp !== $n) {
                    throw new \RuntimeException(sprintf(
                        'row count mismatch (expected %d, got %d): the query dropped or duplicated rows',
                        (int) $exp,
                        $n
                    ));
                }
            }
        }

        $keys   = [];
        $usable = false;
        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new \RuntimeException('answer holds a non-object row');
            }
            $raw = $row['agentkey'] ?? null;
            if (!is_scalar($raw)) {
                continue;   // malformed row: counted by normalizeRow()
            }
            $key = mb_strtolower(trim((string) $raw), 'UTF-8');
            if ($key === '') {
                continue;
            }
            if (isset($keys[$key])) {
                throw new \RuntimeException('duplicate AgentId in the answer');
            }
            $keys[$key] = true;
            if (preg_match(self::KEY_RE, $key) === 1) {
                $usable = true;
            }
        }
        if ($n > 0 && !$usable) {
            throw new \RuntimeException('non-empty answer without any usable AgentId (schema change?)');
        }

        return $rows;
    }

    /**
     * One answer row to a storable record (spec section 6.2), or null when
     * the row is malformed (no usable AgentId). Only the keys listed here are
     * ever kept; MCP targets are scrubbed before anything else sees them.
     *
     * @param array<string,mixed> $r row with lower-cased keys
     * @return array<string,mixed>|null
     */
    private static function normalizeRow(array $r): ?array
    {
        $raw = $r['agentkey'] ?? null;
        if (!is_scalar($raw)) {
            return null;
        }
        $agentId = mb_strtolower(trim((string) $raw), 'UTF-8');
        // 'null' would become SQL NULL through GLPI's quoting: malformed.
        if ($agentId === 'null' || preg_match(self::KEY_RE, $agentId) !== 1) {
            return null;
        }

        $relatedProcess = self::text($r['relatedprocess'] ?? null, 255);
        $name           = self::text($r['displayname'] ?? null, 255);
        if ($name === '') {
            $name = $relatedProcess !== '' ? $relatedProcess : $agentId;
        }

        $platform = self::text($r['agentplatform'] ?? null, 64);
        if ($platform === '') {
            $platform = 'LocalAgents';
        }

        $lifecycle = self::text($r['lifecycle'] ?? null, 32);
        switch (mb_strtolower($lifecycle, 'UTF-8')) {
            case 'active':
            case '':
                $status = 'active';
                break;
            case 'blocked':
                $status = 'blocked';
                break;
            case 'uninstalled':
                $status = 'uninstalled';
                break;
            case 'deleted':
                $status = 'deleted';
                break;
            default:
                // A removal needs an explicit, known value.
                $status = 'active';
                self::$unknownLifecycle++;
        }

        $accountSid = self::text($r['accountsid'] ?? null, 190);
        if (preg_match('/^S-1-[0-9-]{1,185}$/', $accountSid) !== 1) {
            $accountSid = '';
        }
        $aadDeviceId = mb_strtolower(self::text($r['aaddeviceid'] ?? null, 64), 'UTF-8');
        if (preg_match('/^[0-9a-f-]{36}$/', $aadDeviceId) !== 1) {
            $aadDeviceId = '';
        }
        $machineId = mb_strtolower(self::text($r['mdedeviceid'] ?? null, 64), 'UTF-8');
        if (preg_match('/^[0-9a-f]{40}$/', $machineId) !== 1) {
            $machineId = '';
        }

        $autoApprove = PluginDefendersyncSecretscrub::tri($r['autoapprove'] ?? null);
        $trusted     = PluginDefendersyncSecretscrub::tri($r['trustedprocess'] ?? null);
        if ($autoApprove === null) {
            self::$unknownFlags++;
        }
        if ($trusted === null) {
            self::$unknownFlags++;
        }

        $local  = self::decodeMcps($r['localmcpsjson'] ?? null, $r['localmcptotal'] ?? null, 'local');
        $remote = self::decodeMcps($r['remotemcpsjson'] ?? null, $r['remotemcptotal'] ?? null, 'remote');

        return [
            'agent_id'            => $agentId,
            'name'                => $name,
            'platform'            => $platform,
            'vendor'              => self::text($r['vendor'] ?? null, 255),
            'version'             => self::text($r['agentversion'] ?? null, 100),
            'lifecycle_status'    => $lifecycle,
            'status'              => $status,
            'related_process'     => $relatedProcess,
            'untrusted_process'   => $trusted === false ? 1 : 0,
            'auto_approve'        => $autoApprove === true ? 1 : 0,
            'device_name'         => self::text($r['devicename'] ?? null, 255),
            'aad_device_id'       => $aadDeviceId,
            'defender_machine_id' => $machineId,
            'account_name'        => self::text($r['accountname'] ?? null, 255),
            'account_domain'      => self::text($r['accountdomain'] ?? null, 255),
            'account_sid'         => $accountSid,
            'mde_device_name'     => self::text($r['mdedevicename'] ?? null, 255),
            'last_reported'       => self::extractDate($r['lastreported'] ?? null),
            'last_updated'        => self::extractDate($r['sourceupdated'] ?? null),
            'mcp_list_complete'   => ($local['state'] === 'known' && $local['complete']
                                      && $remote['state'] === 'known' && $remote['complete']) ? 1 : 0,
            'mcps'                => ['local' => $local, 'remote' => $remote],
        ];
    }

    /**
     * Decode one MCP list of a row. 'unknown' means "no write for this kind"
     * (never "empty"): a missing total, a non-empty total with no usable entry,
     * or anything that is not a list of objects.
     *
     * @param mixed $json  JSON text (tostring() in the KQL) or, defensively, an already-decoded list
     * @param mixed $total array_length() of the source list (null when the key is absent)
     * @return array{state:string, items:array<string,array<string,mixed>>, complete:bool}
     */
    private static function decodeMcps($json, $total, string $kind): array
    {
        $unknown = ['state' => 'unknown', 'items' => [], 'complete' => false];
        if ($total === null || is_bool($total) || !is_numeric($total)) {
            return $unknown;
        }
        $total = (int) $total;
        if ($total < 0) {
            return $unknown;
        }
        if ($total === 0) {
            if ($json === null || $json === [] || (is_string($json) && in_array(trim($json), ['', '[]', 'null'], true))) {
                return ['state' => 'known', 'items' => [], 'complete' => true];
            }
            return $unknown;
        }

        if (is_string($json)) {
            $list = json_decode($json, true, 5, JSON_BIGINT_AS_STRING);
        } elseif (is_array($json)) {
            $list = $json;
        } else {
            return $unknown;
        }
        if (!is_array($list) || $list === [] || !array_is_list($list)) {
            return $unknown;
        }
        foreach ($list as $entry) {
            if (!is_array($entry)) {
                return $unknown;
            }
        }

        $items = [];
        foreach ($list as $entry) {
            $e         = array_change_key_case($entry, CASE_LOWER);
            $name      = self::text($e['name'] ?? null, 255);
            $transport = self::text($e['transporttype'] ?? ($e['type'] ?? null), 64);
            if ($kind === 'local') {
                $s       = PluginDefendersyncSecretscrub::scrubCommand(self::rawString($e['commandname'] ?? null));
                $command = self::cap((string) ($s['text'] ?? ''), 1024);
                $item    = [
                    'command_line'  => $command,
                    'endpoint'      => '',
                    'endpoint_host' => '',
                    'redaction'     => max(0, min(2, (int) ($s['redaction'] ?? 2))),
                    'insecure'      => 0,
                ];
                $target = $command;
            } else {
                $s        = PluginDefendersyncSecretscrub::scrubEndpoint(self::rawString($e['endpoint'] ?? null));
                $endpoint = self::cap((string) ($s['text'] ?? ''), 1024);
                $item     = [
                    'command_line'  => '',
                    'endpoint'      => $endpoint,
                    'endpoint_host' => self::cap(mb_strtolower((string) ($s['host'] ?? ''), 'UTF-8'), 255),
                    'redaction'     => max(0, min(2, (int) ($s['redaction'] ?? 2))),
                    'insecure'      => !empty($s['insecure']) ? 1 : 0,
                ];
                $target = $endpoint;
            }
            $item['name']      = $name;
            $item['transport'] = $transport;
            // Key on scrubbed text only: no hash of a secret is ever stored.
            $key = sha1($kind . "\n" . mb_strtolower($name, 'UTF-8') . "\n" . mb_strtolower($transport, 'UTF-8') . "\n" . $target);
            if (!isset($items[$key])) {
                $items[$key] = $item;   // duplicates collapsed by key
            }
        }

        return [
            'state'    => 'known',
            'items'    => $items,
            'complete' => $total <= self::MCP_CAP && count($list) === $total,
        ];
    }

    /**
     * Known present agents, read before any write: agent_id => [id, last_reported].
     * A DB error throws (the run fails before any write).
     *
     * @return array<string|int,array{id:int,last_reported:?string}>
     */
    private static function loadKnownPresent(): array
    {
        global $DB;
        $out = [];
        foreach ($DB->request([
            'SELECT' => ['id', 'agent_id', 'last_reported'],
            'FROM'   => self::AGENTS_TABLE,
            'WHERE'  => ['status' => PluginDefendersyncAgent::PRESENT_STATUSES],
        ]) as $row) {
            $lr = $row['last_reported'] ?? null;
            $out[(string) $row['agent_id']] = [
                'id'            => (int) $row['id'],
                'last_reported' => ($lr === null || $lr === '') ? null : (string) $lr,
            ];
        }
        return $out;
    }

    /**
     * Existing agent rows of this answer, agent_id => row, read in chunks
     * (never an empty IN list).
     *
     * @param list<string> $agentIds
     * @return array<string|int,array<string,mixed>>
     */
    private static function loadExisting(array $agentIds): array
    {
        global $DB;
        $out = [];
        foreach (array_chunk($agentIds, self::CHUNK) as $chunk) {
            if ($chunk === []) {
                continue;
            }
            foreach ($DB->request([
                'FROM'  => self::AGENTS_TABLE,
                'WHERE' => ['agent_id' => $chunk],
            ]) as $row) {
                $out[(string) $row['agent_id']] = $row;
            }
        }
        return $out;
    }

    /**
     * Insert or update one agent row, with the fresh match and the sticky-link
     * rule of spec section 5. Returns the row id, the result, whether the
     * status changed, and the link written (for the MCP rows).
     *
     * @param array<string,mixed>      $rec
     * @param array<string,mixed>|null $existing
     * @return array{id:int, result:string, status_changed:bool, computers_id:int, entities_id:int, status:string}
     */
    private static function upsertAgent(array $rec, ?array $existing, PluginDefendersyncAgentmatcher $m, string $now): array
    {
        global $DB;

        $fresh       = $m->match($rec['defender_machine_id'], $rec['device_name'], $rec['mde_device_name']);
        $oldComputer = (int) ($existing['computers_id'] ?? 0);

        if ($fresh['link_status'] === 'matched') {
            $computersId = (int) $fresh['computers_id'];
            $entitiesId  = $m->entityOf($computersId);
            $linkStatus  = 'matched';
            $method      = (string) $fresh['match_method'];
            self::$matched++;
            if ($method === 'machine_id') {
                self::$byMachine++;
            } else {
                self::$byHost++;
            }
        } elseif ($oldComputer > 0 && $m->computerExists($oldComputer)) {
            // Sticky: no fresh unique match, the previous link is retained.
            $computersId = $oldComputer;
            $entitiesId  = $m->entityOf($oldComputer);
            $linkStatus  = 'kept';
            $method      = (string) ($existing['match_method'] ?? '');
            self::$kept++;
        } else {
            // No link, or the linked computer was purged.
            $computersId = 0;
            $entitiesId  = 0;
            $linkStatus  = (string) $fresh['link_status'];
            $method      = (string) $fresh['match_method'];
            if ($linkStatus === 'ambiguous') {
                self::$ambiguous++;
            } else {
                self::$unmatched++;
            }
        }

        $status = (string) $rec['status'];
        $data   = [
            'entities_id'         => $entitiesId,
            'name'                => self::cap($rec['name'], 255),
            'platform'            => self::cap($rec['platform'], 64),
            'vendor'              => self::cap($rec['vendor'], 255),
            'version'             => self::cap($rec['version'], 100),
            'lifecycle_status'    => self::cap($rec['lifecycle_status'], 32),
            'status'              => $status,
            'related_process'     => self::cap($rec['related_process'], 255),
            'untrusted_process'   => (int) $rec['untrusted_process'],
            'auto_approve'        => (int) $rec['auto_approve'],
            'device_name'         => self::cap($rec['device_name'], 255),
            'aad_device_id'       => $rec['aad_device_id'],
            'defender_machine_id' => $rec['defender_machine_id'],
            'account_name'        => self::cap($rec['account_name'], 255),
            'account_domain'      => self::cap($rec['account_domain'], 255),
            'account_sid'         => $rec['account_sid'],
            'computers_id'        => $computersId,
            'link_status'         => $linkStatus,
            'match_method'        => self::cap($method, 16),
            'mcp_list_complete'   => (int) $rec['mcp_list_complete'],
            'last_reported'       => $rec['last_reported'],
            'last_updated'        => $rec['last_updated'],
            'last_seen'           => $now,
            'date_mod'            => $now,
        ];

        if ($existing === null) {
            // A new row whose status is already gone IS inserted: it is history (purged after 90 days).
            $DB->insert(self::AGENTS_TABLE, $data + [
                'agent_id'          => $rec['agent_id'],
                'first_seen'        => $now,
                'status_changed_at' => $now,
            ]);
            $id = (int) $DB->insertId();
            if ($id <= 0) {
                throw new \RuntimeException('agent row insert returned no id');
            }
            self::$new++;
            return [
                'id'             => $id,
                'result'         => 'new',
                'status_changed' => false,
                'computers_id'   => $computersId,
                'entities_id'    => $entitiesId,
                'status'         => $status,
            ];
        }

        $id        = (int) $existing['id'];
        $oldStatus = (string) ($existing['status'] ?? '');
        $changed   = $oldStatus !== $status;

        $result = 'same';
        foreach ($data as $col => $val) {
            if ($col === 'last_seen' || $col === 'date_mod') {
                continue;
            }
            if ((string) ($existing[$col] ?? '') !== (string) ($val ?? '')) {
                $result = 'changed';
                break;
            }
        }

        if ($changed) {
            $data['status_changed_at'] = $now;
            self::$statusChanged++;
            if (in_array($status, ['uninstalled', 'deleted'], true)
                && in_array($oldStatus, PluginDefendersyncAgent::PRESENT_STATUSES, true)) {
                self::$removedBySource++;
            }
        }

        $DB->update(self::AGENTS_TABLE, $data, ['id' => $id]);

        if ((int) ($existing['computers_id'] ?? 0) !== $computersId
            || (int) ($existing['entities_id'] ?? 0) !== $entitiesId) {
            $DB->update(
                self::MCPS_TABLE,
                ['computers_id' => $computersId, 'entities_id' => $entitiesId],
                ['plugin_defendersync_agents_id' => $id]
            );
        }

        return [
            'id'             => $id,
            'result'         => $result,
            'status_changed' => $changed,
            'computers_id'   => $computersId,
            'entities_id'    => $entitiesId,
            'status'         => $status,
        ];
    }

    /**
     * Upsert the MCP rows of one agent, then the per-agent, per-kind child
     * sweep (spec section 6.3). A kind whose list is 'unknown' is not written
     * at all. The sweep runs only for a known and complete list of a present
     * agent, behind childSweepAllowed(); no ratio cap (per-item sweep).
     *
     * @param array<string,mixed> $rec
     */
    private static function syncMcps(int $agentRowId, array $rec, int $computersId, int $entitiesId, PluginDefendersyncGraphapi $api, string $now): void
    {
        global $DB;

        $present = in_array((string) $rec['status'], PluginDefendersyncAgent::PRESENT_STATUSES, true);

        foreach (['local', 'remote'] as $kind) {
            $list = $rec['mcps'][$kind] ?? null;
            if (!is_array($list) || ($list['state'] ?? '') !== 'known') {
                self::$mcpUnknownLists++;
                continue;
            }

            $byKey = [];
            foreach ($DB->request([
                'SELECT' => ['id', 'mcp_key', 'status'],
                'FROM'   => self::MCPS_TABLE,
                'WHERE'  => ['plugin_defendersync_agents_id' => $agentRowId, 'mcp_kind' => $kind],
            ]) as $row) {
                $byKey[(string) $row['mcp_key']] = $row;
            }

            foreach ($list['items'] as $key => $item) {
                $key    = (string) $key;
                $fields = [
                    'entities_id'   => $entitiesId,
                    'computers_id'  => $computersId,
                    'name'          => self::cap((string) $item['name'], 255),
                    'transport'     => self::cap((string) $item['transport'], 64),
                    'command_line'  => $item['command_line'],
                    'endpoint'      => $item['endpoint'],
                    'endpoint_host' => $item['endpoint_host'],
                    'redaction'     => (int) $item['redaction'],
                    'insecure'      => (int) $item['insecure'],
                    'last_seen'     => $now,
                    'date_mod'      => $now,
                ];
                if (isset($byKey[$key])) {
                    if ((string) $byKey[$key]['status'] !== 'present') {
                        $fields['status']            = 'present';
                        $fields['status_changed_at'] = $now;
                    }
                    $DB->update(self::MCPS_TABLE, $fields, ['id' => (int) $byKey[$key]['id']]);
                } else {
                    $DB->insert(self::MCPS_TABLE, $fields + [
                        'plugin_defendersync_agents_id' => $agentRowId,
                        'mcp_key'                       => $key,
                        'mcp_kind'                      => $kind,
                        'status'                        => 'present',
                        'first_seen'                    => $now,
                        'status_changed_at'             => $now,
                    ]);
                }
                self::$mcpPresent++;
                if ((int) $item['redaction'] === 2) {
                    self::$mcpSecret++;
                }
            }

            if (empty($list['complete']) || !$present) {
                continue;
            }
            $stale = [];
            foreach ($byKey as $key => $row) {
                if ((string) $row['status'] === 'present' && !isset($list['items'][(string) $key])) {
                    $stale[] = (int) $row['id'];
                }
            }
            if ($stale === []) {
                continue;
            }
            if (!self::childSweepAllowed($api)) {
                self::$guardSkipped += count($stale);
                continue;
            }
            $DB->update(
                self::MCPS_TABLE,
                ['status' => 'removed', 'status_changed_at' => $now, 'date_mod' => $now],
                ['id' => $stale, 'status' => 'present']
            );
            self::$mcpRemoved += PluginDefendersyncDestructiveguard::affectedRows();   // read right after the update
        }
    }

    /**
     * MCP counters and the local risk of one agent, from its present MCP rows
     * (counted in PHP: at most 2 x MCP_CAP rows) and its two flags.
     */
    private static function recomputeRisk(int $agentRowId): void
    {
        global $DB;

        $local    = 0;
        $remote   = 0;
        $secret   = 0;
        $insecure = 0;
        foreach ($DB->request([
            'SELECT' => ['mcp_kind', 'redaction', 'insecure'],
            'FROM'   => self::MCPS_TABLE,
            'WHERE'  => ['plugin_defendersync_agents_id' => $agentRowId, 'status' => 'present'],
        ]) as $row) {
            if ((string) $row['mcp_kind'] === 'remote') {
                $remote++;
            } else {
                $local++;
            }
            if ((int) $row['redaction'] === 2) {
                $secret++;
            }
            if ((int) $row['insecure'] !== 0) {
                $insecure++;
            }
        }

        $agent = null;
        foreach ($DB->request([
            'SELECT' => ['auto_approve', 'untrusted_process'],
            'FROM'   => self::AGENTS_TABLE,
            'WHERE'  => ['id' => $agentRowId],
            'LIMIT'  => 1,
        ]) as $row) {
            $agent = $row;
        }
        if ($agent === null) {
            throw new \RuntimeException('agent row vanished before the risk update');
        }

        $risk = PluginDefendersyncAgent::computeRisk([
            'auto_approve'       => (int) $agent['auto_approve'],
            'untrusted_process'  => (int) $agent['untrusted_process'],
            'mcp_count'          => $local + $remote,
            'mcp_secret_count'   => $secret,
            'mcp_insecure_count' => $insecure,
        ]);

        $DB->update(self::AGENTS_TABLE, [
            'mcp_count'          => $local + $remote,
            'mcp_local_count'    => $local,
            'mcp_remote_count'   => $remote,
            'mcp_secret_count'   => $secret,
            'mcp_insecure_count' => $insecure,
            'risk_level'         => self::cap((string) ($risk['level'] ?? 'none'), 16),
            'risk_score'         => max(0, min(255, (int) ($risk['score'] ?? 0))),
            'risk_flags'         => self::cap((string) ($risk['flags'] ?? ''), 255),
        ], ['id' => $agentRowId]);
    }

    /**
     * Gate of the per-agent MCP removal sweep: the breaker is closed (checked
     * on every call) and the agent_sync job is healthy, acceptPartial (a
     * per-item sweep, rule section 3). Fail closed: the verdict is cached only
     * once known, and any error while computing it is a refusal. The first
     * refusal logs one line; later ones are only counted.
     */
    private static function childSweepAllowed(PluginDefendersyncGraphapi $api): bool
    {
        $tripped = $api->tripped();
        if (!$tripped) {
            if (!self::$childSweepChecked) {
                try {
                    PluginDefendersyncDestructiveguard::assertRunHealthy(
                        self::RUN_JOB,
                        self::runMaxAge(),
                        !$api->tripped(),
                        true,   // acceptPartial: per-item sweep
                        self::RUN_STUCK_AFTER
                    );
                    self::$childSweepRefusal = null;
                } catch (\DomainException $e) {
                    self::$childSweepRefusal = self::trimError($e->getMessage());
                } catch (\Throwable $e) {
                    self::$childSweepRefusal = 'health check unavailable: ' . get_class($e);
                }
                self::$childSweepChecked = true;
            }
            if (self::$childSweepRefusal === null) {
                return true;
            }
        }

        if (!self::$childSweepWarned) {
            self::$childSweepWarned = true;
            self::log('[guard] MCP server removal skipped: '
                . ($tripped ? 'the circuit breaker is open' : (string) self::$childSweepRefusal)
                . ' (further skips counted in the summary)');
        }
        return false;
    }

    /**
     * Present -> absent for known agents missing from the answer (spec
     * section 6.4): the only population-wide write. Returns the note of the
     * summary line.
     *
     * @param array<string|int,array{id:int,last_reported:?string}> $knownPresent
     * @param array<string|int,bool>                                $seen
     * @param array<string,mixed>                                   $config
     */
    private static function markAbsent(
        PluginDefendersyncGraphapi $api,
        array $knownPresent,
        array $seen,
        bool $complete,
        int $rowsRead,
        array $config,
        string $now
    ): string {
        global $DB;

        // 1. Age pre-filter: an agent missing from a correct 30-day answer has
        //    its last record more than 30 days old; a recent one means the
        //    answer is wrong, not that the agent is gone.
        $cutoff       = date('Y-m-d H:i:s', time() - self::ABSENT_AFTER_DAYS * DAY_TIMESTAMP);
        $candidateIds = [];
        $absentRecent = 0;
        foreach ($knownPresent as $agentId => $info) {
            if (isset($seen[$agentId])) {
                continue;
            }
            $lr = $info['last_reported'];
            if ($lr === null || $lr < $cutoff) {
                $candidateIds[] = (int) $info['id'];
            } else {
                $absentRecent++;
            }
        }
        if ($absentRecent > 0) {
            self::log(sprintf(
                '[guard] %d present agent(s) missing from the answer reported less than %d days ago: answer suspect, not marked',
                $absentRecent,
                self::ABSENT_AFTER_DAYS
            ));
        }

        $n            = count($candidateIds);
        $approveCount = max(0, (int) ($config['agent_absent_approve_count'] ?? 0));

        // 2. Nothing to mark.
        if ($n === 0) {
            if (self::absentPendingState()['pending'] > 0) {
                self::saveAbsentPending(0, '');
            }
            if ($approveCount > 0) {
                self::clearApproval();   // the approved set is gone: the approval must not cover a later one
            }
            return 'none';
        }

        // 3. This run did not complete.
        if (!$complete || $api->tripped()) {
            self::$guardSkipped += $n;
            self::log('[guard] AI agent absent marking skipped: this run did not complete (malformed rows, failed writes or breaker)');
            self::dropAbsentDecision('the run did not complete');
            return sprintf('skipped %d (run incomplete)', $n);
        }

        // 4. An empty answer never removes a known population.
        if ($rowsRead === 0 && count($knownPresent) > 0) {
            self::$guardSkipped += $n;
            self::log('[guard] AI agent absent marking skipped: the answer held no agent at all');
            self::dropAbsentDecision('the answer held no agent at all');
            return sprintf('skipped %d (the answer held no agent at all)', $n);
        }

        // 5. Run health, population-wide: a partial previous run blocks too.
        $refusal = null;
        try {
            PluginDefendersyncDestructiveguard::assertRunHealthy(
                self::RUN_JOB,
                self::runMaxAge(),
                true,
                false,   // acceptPartial: population-wide
                self::RUN_STUCK_AFTER
            );
        } catch (\DomainException $e) {
            $refusal = self::trimError($e->getMessage());
        } catch (\Throwable $e) {
            $refusal = 'health check unavailable: ' . get_class($e);
        }
        if ($refusal !== null) {
            self::$guardSkipped += $n;
            self::log('[guard] AI agent absent marking skipped: ' . $refusal);
            self::dropAbsentDecision('the run-health check refused');
            return sprintf('skipped %d (%s)', $n, $refusal);
        }

        // 6. Preview: ratio cap, whole-population refusal, dry-run, one-shot approval.
        $dryRun = !isset($config['agent_absent_dry_run']) || (int) $config['agent_absent_dry_run'] !== 0;
        $p = PluginDefendersyncDestructiveguard::preview(
            array_map(static fn ($id) => 'agent#' . $id, $candidateIds),
            count($knownPresent),
            [
                'dry_run'                 => $dryRun ? 1 : 0,
                'max_ratio'               => self::ABSENT_MAX_RATIO,
                'min_affected'            => self::ABSENT_MIN_AFFECTED,
                'refuse_whole_population' => true,
                'sample'                  => 10,
                'approve_count'           => $approveCount,
            ]
        );
        PluginDefendersyncDestructiveguard::logPreview('mark AI agents absent', $p);
        if ($approveCount > 0) {
            self::clearApproval();   // one-shot, whatever the verdict
        }

        // 7. Act on the preview.
        if (!empty($p['would_run'])) {
            $marked = 0;
            foreach (array_chunk($candidateIds, self::CHUNK) as $chunk) {
                if ($chunk === []) {
                    continue;
                }
                $DB->update(
                    self::AGENTS_TABLE,
                    ['status' => 'absent', 'status_changed_at' => $now, 'date_mod' => $now],
                    ['id' => $chunk, 'status' => PluginDefendersyncAgent::PRESENT_STATUSES]
                );
                $marked += PluginDefendersyncDestructiveguard::affectedRows();   // read right after the update
            }
            self::saveAbsentPending(0, '');
            return sprintf('marked %d', $marked);
        }
        if (!empty($p['refused'])) {
            self::saveAbsentPending($n, mb_substr((string) $p['reason'], 0, 255, 'UTF-8'));
            self::$guardSkipped += $n;
            return sprintf('refused %d', $n);
        }
        self::saveAbsentPending($n, 'dry-run');
        return sprintf('dry-run would mark %d', $n);
    }

    /**
     * Retention: retired agents (uninstalled / deleted / absent) and removed
     * MCP rows whose status changed more than RETENTION_DAYS ago. Age only;
     * present / active rows are never purged by age. Batches of 500, at most
     * 20 batches per run; never an empty IN list.
     */
    private static function purgeRetired(): void
    {
        global $DB;

        $cutoff = date('Y-m-d H:i:s', time() - self::RETENTION_DAYS * DAY_TIMESTAMP);
        $agents = 0;
        $mcps   = 0;

        for ($batch = 0; $batch < self::PURGE_BATCHES; $batch++) {
            $ids = [];
            foreach ($DB->request([
                'SELECT' => ['id'],
                'FROM'   => self::AGENTS_TABLE,
                'WHERE'  => [
                    'status'            => PluginDefendersyncAgent::GONE_STATUSES,
                    'status_changed_at' => ['<', $cutoff],
                ],
                'ORDER'  => 'id ASC',
                'LIMIT'  => self::CHUNK,
            ]) as $row) {
                $ids[] = (int) $row['id'];
            }
            if ($ids === []) {
                break;
            }
            $DB->delete(self::MCPS_TABLE, ['plugin_defendersync_agents_id' => $ids]);
            $mcps += PluginDefendersyncDestructiveguard::affectedRows();
            $DB->delete(self::AGENTS_TABLE, ['id' => $ids, 'status' => PluginDefendersyncAgent::GONE_STATUSES]);
            $agents += PluginDefendersyncDestructiveguard::affectedRows();
            if (count($ids) < self::CHUNK) {
                break;
            }
        }

        $DB->delete(self::MCPS_TABLE, [
            'status'            => 'removed',
            'status_changed_at' => ['<', $cutoff],
        ]);
        $mcps += PluginDefendersyncDestructiveguard::affectedRows();

        if ($agents > 0 || $mcps > 0) {
            self::log(sprintf(
                'Purged %d retired AI agent(s) and %d MCP server row(s) older than %d days.',
                $agents,
                $mcps,
                self::RETENTION_DAYS
            ));
        }
    }

    /** Pending absent-marking state for the config section (narrow update of row 1). Never throws. */
    private static function saveAbsentPending(int $n, string $reason): void
    {
        global $DB;
        try {
            $DB->update(self::CONFIG_TABLE, [
                'agent_absent_pending'        => max(0, $n),
                'agent_absent_pending_reason' => mb_substr($reason, 0, 255, 'UTF-8'),
            ], ['id' => 1]);
        } catch (\Throwable $e) {
            self::log('Pending absent state could not be saved: ' . get_class($e));
        }
    }

    /**
     * This run made no absent-marking decision (skipped before the preview,
     * or failed): forget the previous run's pending state, so the config
     * section never offers an approval for a decision the last run did not
     * make, and drop any approval, so it never outlives the decision it was
     * given for (one-shot: the next run uses it or drops it). $why is a fixed
     * text, never row data. Never throws.
     */
    private static function dropAbsentDecision(string $why): void
    {
        $hadApproval = self::absentPendingState()['approved'] > 0;
        self::saveAbsentPending(0, '');
        self::clearApproval();
        if ($hadApproval) {
            self::log('[guard] AI agent absent approval dropped unused: ' . $why);
        }
    }

    /** Clear the one-shot approval (narrow update of row 1). Never throws. */
    private static function clearApproval(): void
    {
        global $DB;
        try {
            $DB->update(self::CONFIG_TABLE, ['agent_absent_approve_count' => 0], ['id' => 1]);
        } catch (\Throwable $e) {
            self::log('[guard] AI agent absent approval could not be cleared: ' . get_class($e));
        }
    }

    // ------------------------------------------------------------------ value helpers

    /**
     * Like Sync::extractDate(), plus a range check: a date before 2020-01-01 or
     * more than one day in the future is not a Defender timestamp (null).
     */
    private static function extractDate($value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        $timestamp = null;
        if ($value instanceof \DateTimeInterface) {
            $timestamp = $value->getTimestamp();
        } elseif (is_int($value)) {
            $timestamp = $value;
        } elseif (is_string($value)) {
            $trimmed = trim($value);
            if ($trimmed === '') {
                return null;
            }
            $parsed = strtotime($trimmed);
            if ($parsed === false) {
                return null;
            }
            $timestamp = $parsed;
        }
        if ($timestamp === null) {
            return null;
        }
        $min = strtotime('2020-01-01 00:00:00');
        if (($min !== false && $timestamp < $min) || $timestamp > time() + DAY_TIMESTAMP) {
            return null;
        }
        return date('Y-m-d H:i:s', $timestamp);
    }

    /** Printable, capped text through the scrubber's text rules. */
    private static function text($value, int $max): string
    {
        return self::cap(PluginDefendersyncSecretscrub::text($value, $max), $max);
    }

    /** Raw scalar as a string for the scrubbers ('' for anything else). */
    private static function rawString($value): string
    {
        if (is_string($value)) {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            return (string) $value;
        }
        return '';
    }

    /**
     * Hard cap to the column width (characters). The literal "null" gives ''
     * (GLPI's quoting turns it into SQL NULL, which a NOT NULL column refuses).
     */
    private static function cap(string $s, int $max): string
    {
        if (strcasecmp(trim($s), 'null') === 0) {
            return '';
        }
        return mb_strlen($s, 'UTF-8') > $max ? mb_substr($s, 0, $max, 'UTF-8') : $s;
    }

    /** Collapse an error to a single readable log line (copy of Sync::trimError()). */
    private static function trimError(string $message): string
    {
        $message = preg_replace('/\s+/', ' ', trim($message)) ?? $message;
        return mb_strlen($message) > 300 ? mb_substr($message, 0, 300) . '…' : $message;
    }

    private static function log(string $message): void
    {
        // Logging must never break the run (nor pollute an AJAX JSON answer
        // with a PHP warning when the log file is not writable).
        try {
            @Toolbox::logInFile('defendersync', '[DefenderSync AI agents] ' . $message . "\n", true);
        } catch (\Throwable $e) {
            // Swallowed on purpose.
        }
    }
}
