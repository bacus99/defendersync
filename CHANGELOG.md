# Changelog

## Unreleased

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
