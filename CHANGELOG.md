# Changelog

## 1.4.1 — 2026-12-11

Fixes from the GLPI plugin catalog review, plus the expandable proof /
description display change below. No schema change.

### Security
- **Vulnerability page: affected items are restricted to the user's
  entities.** The "Affected items" list of a vulnerability listed every
  Computer / NetworkEquipment linked to the CVE, in every entity (name, link,
  status, installed-software proof). It now keeps only items of an itemtype
  the user can read and whose entity is in the active entities (recursive
  items of parent entities included); the "Affected items (N)" count is taken
  from that filtered set. Rows of purged items are no longer listed.
- **"Sync now" error toast escapes the server text.** The error comes from the
  exception message, which can quote up to 300 chars of the Defender response
  body, and `glpi_toast_error()` renders HTML. Same escaping on the per-model
  offboarding toggle toast.
- **`client_secret` is undisclosed** (`$undisclosedFields`): the REST API no
  longer returns it (it was encrypted, but still returned to config READ).

### Changed
- **CSP:** the three inline scripts (config page, Security tab "Sync now",
  per-model toggle) are printed through `Html::scriptBlock()`, which adds
  GLPI's CSP nonce; the plugin declares `csp_compliant` (no inline script or
  event handler left).
- **Install / upgrade** run the column, index and key changes through GLPI's
  `Migration` (`addField` / `dropField` / `dropKey` / `addKey`, each checks
  existence first) and the pre-1.1.0 `computers_id` backfills through
  `$DB->update()`; tables are dropped with `$DB->dropTable()`. `CREATE TABLE`
  stays a plain statement, as in GLPI core migrations. Same resulting schema.
- **Packaging:** `download_url` points at the release tarball built by
  `build.ps1` (top folder `defendersync/`), not GitHub's source archive
  (`defendersync-<version>/`, which the marketplace cannot install).

### Changed (display)
- **Detection proof and description are readable in full.** The Security tab
  (and the proof column of the vulnerability page) cut the proof at 120 chars
  and the description at 90, with the rest only in a hover tooltip. Both now
  show a longer preview (200 / 240 chars) that expands inline (native
  `<details>`, line breaks kept, preview hidden once open) to the full stored
  text; the description keeps its MSRC / search link inside the expanded block
  ("Advisory"). Display only: the database already held the full text (proof
  capped at 8000 chars at sync time), no resync needed. Same change as
  nexposesync.

## 1.4.0 — 2026-11-24

AI agent inventory: the local AI agents (and their MCP servers) that Defender
for Endpoint discovers on devices, read from the Defender XDR `AgentsInfo`
advanced hunting table through Microsoft Graph and cached in GLPI. A separate
job with its own run health, banner, enable flag and HTTP client: the findings
sync is not touched. Off after the upgrade, and absent marking is dry-run.
Not run against a live GLPI or tenant when written (no local PHP): see "To
verify live" below.

### Added
- **AI agent inventory** of local AI agents and their MCP servers, read from
  `AgentsInfo` with ONE advanced hunting query per run
  (`POST https://graph.microsoft.com/v1.0/security/runHuntingQuery`, last 30
  days, KQL owned by `PluginDefendersyncAgentsync::buildQuery()`; no user or
  config value is ever put in the query).
  - New automatic action `AgentSync` (`PluginDefendersyncAgentsync`, daily,
    registered Waiting / external): it does nothing (one "disabled" log line,
    no run row) until **Enable the daily AI agent inventory sync** is ticked.
  - Run job `agent_sync` in `glpi_plugin_defendersync_runs` (never mixed with
    the findings job `sync`), with its own "DefenderSync AI agents" run-health
    banner on the config section, both lists, both forms and the Computer tab.
  - One row per Defender AgentId (one agent x one device x one account), linked
    to a GLPI Computer by the Defender machine id (DeviceInfo join, looked up
    in the findings sync's assets table) or else by short hostname; several
    candidates give `ambiguous` and no link. A link is sticky: it only moves on
    a unique match of another computer or when the linked computer is purged.
- **UI** (right `plugin_defendersync_agent`, READ only):
  - Assets > **AI agents** and Assets > **AI agent MCP servers** search lists
    (default filter: present rows), an agent form (detail, device, MCP servers,
    "Same agent on other computers") and an MCP form ("Same MCP server
    elsewhere"). Both tables carry `entities_id` (the linked computer's
    entity), so Search and the forms are entity-restricted.
  - Computer > **AI agents** tab: summary tiles, present agents, their MCP
    servers, collapsed history of agents no longer reported. "Unknown, not
    clean" line when the computer is not matched to a Defender device. Hidden
    when the job is disabled and the computer never had an agent row.
  - A **local risk heuristic** "Local risk (DefenderSync)" (none / low /
    medium / high, flags `auto_approve`, `untrusted_process`, `mcp_secret`,
    `mcp_insecure_remote`, `mcp_present`). It is not Microsoft's risk level
    (that one needs Microsoft 365 E7 / Agent 365). The "device has critical /
    high Defender findings" chip is computed at render from the findings
    cache, never stored.
- **Exposure API** (additive, `forItem()` / `forComputer()` / `sourceHealth()`
  / `statusLevel()` unchanged): `agentsForComputer()` (counts over present
  agents, worst local risk, up to 10 vendors, last reported; `null` = unknown,
  never "no agent"), `agentSourceHealth()` and `agentStatusLevel()`. The
  `vendors` entries are endpoint-reported text: consumers must HTML-escape
  them.
- Right `plugin_defendersync_agent` (label "AI agent inventory"; READ granted
  to the Super-Admin profile on install / upgrade).
- Tables `glpi_plugin_defendersync_agents` and
  `glpi_plugin_defendersync_agentmcps`, and 5 config columns
  (`agent_sync_enabled` 0, `agent_absent_dry_run` 1, `agent_absent_pending`,
  `agent_absent_pending_reason`, `agent_absent_approve_count`). All created by
  guarded, re-runnable steps; dropped on uninstall with the `AgentSync` task.
- Config section **AI agent inventory (Microsoft Graph)** on Setup > General >
  DefenderSync: enable flag, dry-run flag, pending absent-marking box, a
  **Test AI agent access** button (`ajax/agentvalidate.php`: checks the Graph
  token, the permission, the `AgentsInfo` columns and counts the local
  installs of the last 30 days; nothing saved) and a one-shot **Approve
  marking N agent(s) absent once** button (`ajax/agentapprove.php`). Both
  endpoints need the config UPDATE right.

### Prerequisites
- Microsoft Graph **application** permission `ThreatHunting.Read.All` with
  admin consent, on the SAME app registration as the WindowsDefenderATP
  permissions (no new secret). It grants read access to every advanced
  hunting table, not only `AgentsInfo`.
- Defender for Endpoint Plan 2 (included in Microsoft 365 E5; MDATP_XPLAT
  covers macOS). Local AI agent discovery is documented by Microsoft for
  Windows client devices (Defender Antivirus platform 4.18.26090.9+) and macOS
  (Defender for Endpoint 101.26072.0017+), active mode. **Windows Server is not
  confirmed by Microsoft's documentation** (Defender for Servers onboards them,
  but the discovery is not documented there), and Linux is not covered.
- Commercial cloud only (`graph.microsoft.com`, `login.microsoftonline.com`).
- No Agent 365 / Microsoft 365 E7 needed (their risk fields are not
  `AgentsInfo` columns and are not read).

### Behaviour notes
- **Isolation.** A missing Graph permission (HTTP 403, message names
  `ThreatHunting.Read.All`), a rejected token or a 401 fails only the
  `agent_sync` run (permanent, not retried) and shows in its banner. The
  findings sync, its Defender client, its breaker and its banner are
  unaffected; nothing on the findings path builds a Graph client.
- **Graph client:** its own resilient HTTP instance (own circuit breaker),
  connect 10 s / total 200 s, one retry on 429 / 502 / 503 / 504 under the
  `honour` policy (10 s `Retry-After` cap), no GLPI proxy; the Test button uses
  one attempt and 60 s. A 429 for the tenant hunting CPU quota fails the
  night's run (the next scheduled run retries); a 429 never feeds the breaker.
- **Enabled without credentials:** a `failed` run "Entra credentials not
  configured (tenant / client / secret)", so the banner says why.
- **All or nothing answer.** The whole answer is validated before any write:
  every projected column present, more than 20 000 installs, a row count
  different from the query's own `ExpectedRows`, a duplicate AgentId, a paged
  answer or the service row cap all fail the run with no write.
- **Statuses:** `active` / `blocked` (present), `uninstalled` / `deleted`
  (Defender's explicit lifecycle, mirrored without a ratio cap), `absent`
  (inferred, see below). An unknown lifecycle value stays `active`.
- **MCP servers:** a list that Defender reports incompletely (missing total,
  unusable entries, more than 25) is not written for that kind and the agent
  shows "MCP list incomplete"; removal of an MCP row only happens for a
  known, complete list of a present agent, behind the run-health gate.
- **The first agent run after the upgrade** (and after enabling the job, or
  after a failed / aborted / partial run) marks nothing absent, and removes no
  MCP server: there is no healthy previous run yet.
- **Absent marking** (the only population-wide write): only for present agents
  missing from the answer whose last Defender record is older than 29 days
  (a recently reported agent missing from the answer means the answer is
  suspect: logged, not marked); only after a complete run with a non-empty
  answer and a healthy previous run; capped at 25 % of present agents (from 5
  up) and never the whole population; **dry-run by default**. A refusal is
  shown on the config page with a one-shot Approve button (only while dry-run
  is off). The approval covers exactly the refused count, is used once by the
  next run and is dropped unused if that run cannot evaluate it. An empty
  answer is never approvable.
- **Secrets:** MCP launch commands and endpoints are redacted before storage
  (`PluginDefendersyncSecretscrub`: credential flags, env assignments,
  auth headers, URL userinfo / query, known token shapes, high-entropy
  values; fail-closed `[withheld: unparseable]`) and never logged. Agent
  instructions, descriptions, permissions, owners, memory, MCP credential
  sub-keys and the raw `RawAgentInfo` blob are never requested. Logs carry
  counts, `agent#<id>` labels and exception classes only.
- **Retention:** retired agents (uninstalled / deleted / absent) and removed
  MCP rows are purged 90 days after their status changed (own try/catch, never
  changes the run outcome).
- **Cron return** `volume > 0 ? 1 : 0`, as the findings sync. No "Sync now"
  for agents: use Execute on Setup > Automatic actions > AgentSync.

### Unchanged
- The findings sync (`Sync`, `Defenderapi`, Security tab, vulnerability
  list), the parked offboarding, and the sync-resilience helpers (still
  template 1.2.0; their `preview()` / `approve_count` is used as is).

### Known, not changed (AI agents)
- No paging beyond 20 000 installs (the run fails instead).
- The `AgentsInfo` refresh cadence is unverified: "absent" means "no Defender
  record for 29+ days".
- One answer row whose AgentId fails the format check makes the run `partial`
  and blocks absent marking for that run and the next (fail-closed).
- Unlinked agents live in entity 0 (visible only to profiles that see the root
  entity). A sticky link may keep an agent on a renamed computer until a new
  unique match.
- Any change to the scrub rules re-keys the MCP rows: one night of "removed"
  plus "new" rows.
- Graph error texts and status codes are not verified live.
- New strings are in the flat locale arrays: English-only until a gettext
  migration (as 1.3.0).

### To verify live (AI agents)
- Tenant pre-checks in the Defender portal (schema, full query row count vs
  `ExpectedRows`, `commandName` shape, `DeviceName` format, refresh cadence,
  query duration).
- GLPI 11: `menu_toadd` with an array, `NotFoundHttpException` on the form
  pages, entity restriction and search options 40 / 80, default search with
  `^...$` anchors; upgrade twice (idempotent install).

### Fixed
- **Exposure API reported a long, healthy cron pass as `interrupted`.**
  `PluginDefendersyncExposure::forItem()` and `sourceHealth()` took their
  `synced_at` / `stale` / `state` keys from `Runhealth::decorate()` /
  `exposure()`, which hard-code the template's 3 h stuck window, while this
  plugin's own window is `RUN_STUCK_AFTER` = 12 h (a pass over a large fleet can
  take hours). A consumer such as impact360 therefore saw `state = interrupted`
  for any run between 3 h and 12 h old, although the banner and the guards
  called it healthy. Both now build the keys from `staleness()` with
  `RUN_STUCK_AFTER` and `runMaxAge()`, the same as nexposesync. Key names, types
  and the "existing keys win" rule are unchanged.
- **A non-empty but unusable Defender answer no longer reaches a destructive
  write.**
  - Findings: if `/vulnerabilities` returned entries but none yielded a usable
    finding row (no CVE id), the remediation sweep ran with no `NOT` clause and
    flipped every open finding of the machine to `remediated`. The sweep is
    now skipped (logged) in that case. An EMPTY answer still sweeps, as before.
  - Machines: `findMachineIdsByHostname()` skipped machine entries with no
    `id` and returned `[]`, which the caller recorded as unmatched (deleting
    the item's real machine rows; manual "Sync now" was ungated). It now throws
    (`... a returned machine has no usable id`), so the item fails and nothing
    is written. The recycle / purge listener already catches it.
  - Evidence: a non-empty evidence answer from which nothing usable came out
    returned `[]`, which made every stored detection proof blank. It now returns
    `null` (lookup unusable, stored proofs left unchanged, logged).

## 1.3.0 — 2026-11-10

Sync resilience, following the GLPI-Shared rule `glpi-sync-resilience.md`
(helper templates version 1.2.0). A dead Defender API, a rejected credential or
a 200 answer that is not the expected JSON used to look like "no findings" and
could flip real findings to remediated; none of that can happen silently any
more. Not run against a live GLPI when written: see "To verify live" below.

### Added
- **Run history.** New table `glpi_plugin_defendersync_runs` (created on
  install / upgrade, dropped on uninstall): one row per cron pass (job `sync`)
  and one per manual "Sync now" (job `sync_item`, never recorded under `sync`),
  with outcome (success / partial / failed / aborted), processed / failed /
  skipped counts and a scrubbed error. 90 days kept, plus each job's newest run
  and newest success.
- **Run-health banner** on the Defender Security tab (Computer, NetworkEquipment),
  the global vulnerability list, the vulnerability page and the config page:
  "last successful run N ago" when older than max(2 days, 2 x the cron's
  configured frequency), and "latest run failed / was aborted / never finished".
  The upstream error line is shown only to users holding the config UPDATE right.
  Hidden when the scheduled sync is switched off in the config. **After the
  upgrade the banner reads "no completed run has been recorded yet" until the
  first cron run has finished.**
- **Poison-item stall counter** (batched mode only, `sync_batch_size` > 0): new
  config columns `sync_stall_item` / `sync_stall_count`. After 3 circuit-breaker
  aborts in a row on the same item the item is parked for one pass (counted as
  skipped, logged) and the run continues past it. Only a breaker abort moves the
  counter (not a permanent auth failure, not per-item failures); a park keeps
  its record, never replaced by another item, until a run succeeds.
- **Not-found write cap** (cron pass only): before the loop the run counts, from
  the plugin's own assets table, the items that currently hold a real machine
  row; an item that held one and is now "no machine found" is a flip, and the
  flips are capped (25 % of that population, from 5 flips up, never the whole
  population). When it trips, the "unmatched" write and the stale-machine-row
  delete are skipped for the rest of the run, counted in the run's summary
  line, and one `[guard] not-found writes capped: <reason>` line is logged. This
  protects against a wrong-but-valid empty answer (`{"value":[]}`) for every
  hostname search.
- **Exposure API**: `forItem()` / `forComputer()` results gain `synced_at`,
  `stale` and `state` (last successful cron sync; existing keys unchanged, a
  `null` answer stays `null`); new `PluginDefendersyncExposure::sourceHealth()`
  returns the same keys at source level.
- Approval queue (parked, see below): `claim_token`, `claimed_at`, `result`
  columns on `glpi_plugin_defendersync_reviews`; statuses `processing`,
  `needs_attention`, `dismissed`; Retry / Dismiss buttons.

### Changed (behaviour)
- **Circuit breaker.** Five consecutive infrastructure failures (cURL error, or
  HTTP 502 / 503 / 504 after the retry; the token request counts too) now
  **abort** the run (outcome `aborted`, one log line) instead of failing once per
  item. 4xx, 429 and 500 do not count. Per-item API errors still only fail that
  item.
- **Permanent auth failure.** HTTP 401 anywhere, HTTP 403 on the hostname
  search / Test connection / offboard, and any 4xx from the Entra token endpoint
  (invalid client secret, unknown tenant, ...) now stop the run (outcome
  `failed`) with one clear message that keeps Entra's `error_description`.
  Before, each item failed with the same error. A 403 on a per-machine call
  (machine detail, findings) and on the optional evidence call (missing
  Vulnerability.Read.All) is still only an item failure / "no proof".
- **A 2xx that is not the expected JSON is a failure**, never an empty list: a
  non-JSON or empty body, a list without its `value` key, a machine answer
  without `id`, a token answer without `access_token`. Test connection now fails
  on such an answer too (it passed on any 2xx before). A truncated list (page
  cap of 200 reached, or an `@odata.nextLink` on another host than the
  configured API URL) is a failure instead of silently returning the first
  pages: if you configured the global API URL while Defender answers with
  geo-specific paging links, the affected item will now show "unexpected answer
  ... list truncated" instead of syncing a partial finding list. The
  `@odata.nextLink` check also requires a `/` or `?` right after the configured
  API URL (a lookalike host never receives the bearer token), a list must be a
  real list (`array_is_list`) and a non-empty one must hold objects. The old
  `extractList()` helper was **removed** (replaced by `getListPage()`), not just
  stripped of its "whole response is the list" fallback.
- **Run-health gate before the per-item sweeps of the cron pass**: the
  "no machine found" placeholder write, the delete of stale machine rows and the
  flip of absent findings to `remediated` now also require that the circuit
  breaker has not tripped and that the `sync` job has a fresh recorded success
  whose previous run did not fail, abort or stay running (a previous `partial`
  run does not block). **The first cron run after the upgrade therefore sweeps
  nothing** (no recorded success yet): findings are still upserted, absent ones
  are flipped to remediated from the second run on. After re-enabling a
  disabled sync, the first run sweeps nothing only when the pause was longer
  than the staleness window (max(2 days, 2 x cron frequency)) or the previous
  run failed / aborted. The gate is fail-closed (an error while computing the
  verdict is a refusal, `health check unavailable: <class>`). A refused sweep is
  logged once per run and counted in the run's summary line. Manual "Sync now"
  is not gated (single-item action, no run).
- **Cursor and outcome.** In batched mode the batching cursor / active itemtype
  is held only after `aborted` (circuit breaker), a permanent auth failure or an
  unexpected error; it advances after `success`, `partial` and after a `failed`
  run produced by per-item failures alone (every item failed, no exception: the
  run is still recorded as `failed`). Before 1.3.0 it advanced on every path.
  A run where every item failed is `failed`, not "finished with failures". A
  batch where every item was parked is recorded as `partial`, not `success`
  (note: the banner and guard count `partial` as a success, so it still renews
  "last success"). The log line "Cron run finished (...)" gains an
  "Outcome: ..." suffix and says whether the cursor advanced or was held.
- **Retention purge** now runs in its own guard after the pass and only logs on
  failure: it can no longer turn a successful pass into `failed` or hold the
  cursor. It reads the deleted-row count through
  `PluginDefendersyncDestructiveguard::affectedRows()` (GLPI 11 / 12 safe).
- **The optional evidence call goes through the circuit breaker**: repeated
  502 / 503 / 504 or cURL errors from it count toward the 5 and can abort a run;
  403 and other 4xx do not (still "no proof"). With the default `honour` policy
  and no `Retry-After` header the retry waits 2 s x attempt on a 429 (1 s x
  attempt on a 502 / 503 / 504).
- **Review action (parked)**: a review action that did nothing (row already
  handled, or the claim was lost) now shows a warning instead of "Review action
  completed". New locale string "This review item was already handled or could
  not be claimed." in `en_US` and `fr_FR` (plus the run-health banner and
  approval-queue strings added earlier in 1.3.0).
- **HTTP transport** (plain cURL helper, no Guzzle): connect timeout 10 s is new
  (none was set, libcurl's default is 300 s); total timeout unchanged at 30 s.
  **GET requests and the token request are now retried once** on HTTP 429 /
  502 / 503 / 504 (waiting `Retry-After` up to 10 s, a longer value means "do not
  retry"); the plugin had no 429 handling before. The offboard POST is never
  retried. Interactive calls (Sync now, Test connection, review approval,
  recycle / purge hooks) use one attempt. GLPI's global proxy is not used.
- **Offboard** (parked): any 2xx is success without a body check, and a 404
  ("machine already gone") now counts as success (`offboardMachine()` returns
  `true`).
- **Approval queue** (parked, `PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED = false`,
  nothing of this runs in the current build): approving a review item now claims
  it atomically before the Defender call (at most once, also on a double click
  or two administrators) and settles it as `approved` or `needs_attention` with
  the per-machine result; a failed or interrupted approval is no longer left
  `pending` for a silent replay. Claims stuck in `processing` for 30 minutes
  become `needs_attention` (cron and config page load). Rejecting now only acts
  on a row that is still `pending`.
- **Cron callback** never lets an exception out (a failure before the run
  starts is logged and returns 0). The return contract is unchanged (1 when at
  least one item was synced, 0 otherwise, also for failed / aborted runs; the
  `-1` of `cronReturn()` is deliberately not used: open GLPI 12 question).
  `RunHealth::prune()` is called once per cron pass.
- Error messages keep their shape (`DefenderSync HTTP <code> on <METHOD> <path>:
  ...`) but the query string is no longer part of `<path>` and the server
  snippet is 300 scrubbed characters instead of 500 raw ones.
- `PluginDefendersyncDefenderapi` gains `tripped()` and an optional 6th
  constructor argument (HTTP options); public method signatures are unchanged.

### Not changed
- No default-on destructive behaviour, no flag flipped: offboarding stays
  parked and the findings sync's remediation is still "flip to remediated, never
  delete". No dry-run / preview was added (there is no candidate list to
  approve). The one population-wide risk, a fleet-wide wrong-but-empty hostname
  search flipping every item to "unmatched", is covered by the not-found write
  cap above; the per-item remediation sweeps (findings of one machine) stay on
  the run-health gate only, because normal patching can legitimately close most
  of one machine's findings.

### Known, not changed
- `PluginDefendersyncExposure::forItem()` still sums every real machine row of
  an item. While the gated stale-machine-row delete is refused (first run after
  the upgrade, after a failed run, or once the not-found cap tripped) the
  duplicate stale rows are summed until the next healthy run.
- A fleet-wide valid-empty `/vulnerabilities` answer flips findings to
  `remediated` for a night (the per-item sweep rule allows 100 %; history is
  kept and the next run restores them). A canary on that endpoint is a possible
  later idea.
- The listener `offboardFromDefender()` swallows every error on purpose (it runs
  inside a GLPI event hook and must never block a recycle / purge; parked).
- The locale files are flat `$lang` arrays that GLPI 11 probably does not load:
  the run-health banner is English-only until a gettext migration (separate
  task).

### To verify live
- One run with the console / Entra unreachable (expect one log line, `aborted`,
  cursor unchanged) and one healthy run (the first one sweeps nothing, the
  second does).
- A wrong-but-valid empty hostname search for the whole fleet (expect one
  `[guard] not-found writes capped` line and no mass "unmatched").
- A wrong client secret (expect one `failed` run with the AADSTS text, not one
  error per item), and a per-machine 403.
- `RUN_STUCK_AFTER` (12 h) against the real duration of an unbatched pass.

## 1.2.0 — 2026-07-29

### Added
- **More Device Status fields** on the Computer/NetworkEquipment › Defender
  Security tab: Defender AV status (`defenderAvStatus`), agent version
  (`agentVersion`), and machine tags (`machineTags`) — alongside the existing
  sensor health and onboarding status. All three come inline from the same
  `GET /api/machines/{id}` call the sync already makes — no extra API
  request. `glpi_plugin_defendersync_assets` gains 3 new columns
  (`agent_version`, `machine_tags`, `defender_av_status`). A degraded/disabled
  AV status now surfaces its own warning banner, same pattern as the sensor
  health warning.

## 1.1.1 — 2026-07-16

### Changed
- **Device Status tiles** on the Computer/NetworkEquipment › Defender Security
  tab (Sensor health, Onboarding status, Operating system, Device value) now
  show the label above the value, matching the convention adopted across the
  sibling plugins rather than the value-first layout used at launch.

## 1.1.0 — 2026-07-15

### Added
- **NetworkEquipment support for the findings sync.** Network devices
  (routers, switches) discovered via Defender's authenticated SNMP scans are
  ordinary Machine entities on the same `/api/machines` schema as computers,
  so they're matched by hostname exactly like a Computer — no API client
  changes needed. New "Sync these itemtypes" checkboxes on the config form
  (Setup > General > DefenderSync) enable/disable Computer and Network
  equipment independently; Computer stays on by default. Note: network
  devices only appear in Defender if Authenticated network scans are
  configured on the tenant — otherwise they'll consistently show "no match".
  Printers are explicitly NOT supported: Defender for Endpoint's own API
  doesn't track them — they require Microsoft Defender for IoT / Enterprise
  IoT, a separate product and API, out of scope here.
- The Defender Security tab, the "Sync now" button, and the vulnerability
  reverse view ("Affected items") now all work identically for Computer and
  NetworkEquipment.
- **Switch stack/cluster hostname handling.** Stacked switches are inventoried
  in GLPI as one NetworkEquipment per physical unit (own serial, own rack
  position — e.g. `CTN1-SW-01 - Switch 2 - 2`), but the stack has a single
  network identity, so Defender only ever reports the base hostname
  (`CTN1-SW-01`). `PluginDefendersyncSync::baseHostname()` strips the
  trailing `- Switch ...` suffix before the hostname search (NetworkEquipment
  only); every stack member then resolves to the same Defender machine and
  shares its exposure/findings.

### Changed
- **Schema**: `glpi_plugin_defendersync_assets` and
  `..._vulnerabilities_items` now key on `(itemtype, items_id)` instead of
  `computers_id`, to serve multiple itemtypes from one cache. Existing rows
  are migrated automatically (`itemtype = 'Computer'`, `items_id =
  computers_id`) on upgrade — no data loss.
- `PluginDefendersyncExposure::forComputer()` is unchanged for existing
  consumers (impact360); a new `forItem($itemtype, $itemsId)` generalizes it.
- Cron batching (`sync_batch_size` > 0) now processes one itemtype per run,
  round-robining to the next enabled itemtype once a full pass over the
  current one completes.

## 1.0.2 — 2026-07-15

### Added
- **Device Status on the Computer › Defender Security tab**: sensor health
  (`healthStatus`), onboarding status (`onboardingStatus`), OS
  platform/version, and device value are now cached alongside risk
  score/exposure level (`glpi_plugin_defendersync_assets` — 5 new columns)
  and shown as a stat row under the exposure banner. All fields come inline
  from the same `GET /api/machines/{id}` call the sync already makes — no
  extra API request. A degraded/inactive sensor now surfaces its own warning
  banner, since exposure data for that machine may be stale until it reports
  again.

## 1.0.1 — 2026-07-14

### Added
- **Proof column on the Computer › Defender Security tab** (mirrors
  nexposesync 2.2.2): the per-finding detection proof (installed software
  triggering the CVE + fixing KB) already stored since 1.0.0 is now also
  shown in the tab's findings table (between Exploit and Status), truncated
  at 120 chars with the full text in the tooltip — same pattern as the
  vulnerability page. French translation for "Proof" added.

### Changed
- **Sync now hardening**: `ajax/syncnow.php` raises the PHP time limit to 300s
  (a manual sync makes many API round-trips — token, machine match, paged
  findings, paged evidence — and the default 30s limit killed the request
  mid-run), and the tab's Sync-now JS now reports the HTTP status + response
  snippet when the endpoint dies instead of the misleading catch-all
  "network".

## 1.0.0 — 2026-07-09

Initial release, ported from NexposeSync 2.2.0 with the Rapid7 Nexpose console
replaced by the Microsoft Defender for Endpoint API.

### Offboarding (event-driven) — SHIPPED PARKED
- Disabled at release behind `PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED = false`
  (setup.php): machine removal is not permitted on the Defender tenant yet.
  Hooks are not registered, the related config UI is hidden, and the
  review/savemodel endpoints are blocked. Findings sync is unaffected.
- Offboards the matching Defender machine when a computer is **recycled** via
  the `uninstall` plugin (`plugin_uninstall_before` hook, per-model opt-in
  toggle) or **purged** from the trash (`PRE_ITEM_PURGE`).
- Same gate chain as NexposeSync: per-model toggle (default off) → dry-run →
  approval queue (default on) → offboard. Best-effort: API errors never block
  the GLPI operation.
- The Defender API has no machine delete; `POST /api/machines/{id}/offboard`
  is the destructive analogue.

### Findings sync (cron)
- Daily `PluginDefendersyncSync` automatic action: per computer, machine
  headline (`riskScore`, `exposureLevel`, `lastSeen`) + CVE findings
  (`GET /api/machines/{id}/vulnerabilities`).
- Vulnerability detail is inline in the Defender payload — no per-vuln
  enrichment calls (Nexpose needed 2 extra calls per new vulnerability).
- Severities are Defender's Critical/High/Medium/Low (Nexpose had
  critical/severe/moderate); machine ids are hex strings, not ints.
- Same cache model: assets headline table, persistent vulnerability catalog,
  N-N vulnerable-items with remediated history (30-day retention), unmatched
  placeholder rows, ambiguous-match flag, batch cursor.
- Per-finding detection proof (mirrors nexposesync 2.2.1): Nexpose's
  `results[].proof` has no inline equivalent in Defender, so the proof comes
  from `GET /api/vulnerabilities/machinesVulnerabilities` — installed software
  (vendor/product/version) triggering each CVE + fixing KB. Stored on the
  vulnerable-item row (`proof` text column), shown on the vulnerability page's
  affected-computers table. Best-effort: needs the extra
  `Vulnerability.Read.All` permission; on failure the sync continues and
  existing proofs are left unchanged.

### UI
- Computer › **Defender Security** tab (risk score + exposure level tiles,
  severity chips, findings table, Sync now button).
- Global **Defender vulnerabilities** search list under Assets + per-CVE
  reverse view (affected computers), MSRC/NVD reference links.
- Config tab on Setup › General: tenant/client credentials (secret encrypted
  via GLPIKey), dry-run, approval queue, sync knobs, pending approvals.
- Profile rights: `plugin_defendersync_security`,
  `plugin_defendersync_vulnerability` (READ).

### Auth
- OAuth2 client credentials against Microsoft Entra ID; token cached and
  refreshed before expiry during long cron passes. Requires WindowsDefenderATP
  application permissions `Machine.Read.All` + `Machine.Offboard`.
