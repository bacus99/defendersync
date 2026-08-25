# Changelog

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
