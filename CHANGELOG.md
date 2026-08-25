# Changelog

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
