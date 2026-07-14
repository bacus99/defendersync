# CLAUDE.md — DefenderSync (GLPI 11)

## Shared conventions

Conventions for all of my GLPI 11 plugins live in [`../GLPI-Shared/`](../GLPI-Shared/CLAUDE.md). **Read those rules first** for any task: versioning, namespacing, hooks, DB API, validation workflow, migrations, AJAX endpoints, build/release. This file only covers what's specific to *this* plugin.

## Project scope

DefenderSync keeps **Microsoft Defender for Endpoint** in sync with the GLPI CMDB in two directions. It is a 1:1 port of the sibling [`../nexposesync`](../nexposesync/CLAUDE.md) plugin (same architecture, gates, cache model); differences from NexposeSync are called out below.

> **⏸️ Offboarding is PARKED** (machine removal not permitted on the Defender tenant yet): `PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED = false` in `setup.php` disables the recycle/purge hooks, the per-model toggle form injection, the dry-run/approval-queue config UI, and hard-blocks `ajax/review.php` + `ajax/savemodel.php`. `saveConfig()` skips the `dry_run`/`review_queue_enabled` columns while parked so stored settings survive. The code below all still exists and is one flag flip away. Only the findings sync (B) is active.

**A. Offboarding (event-driven, no cron).** Offboards a computer's machine from Defender when it is recycled or purged in GLPI:
- **Recycle** (via the `pluginsGLPI/uninstall` plugin) → `plugin_uninstall_before` hook, gated by a **per-uninstall-model opt-in toggle** (destructive action, defaults to disabled).
- **Direct purge** from trash → `PRE_ITEM_PURGE` hook on Computer, gated by global config.
- Resolves GLPI computer → Defender machine **by hostname** (`$filter=startswith(computerDnsName,...)` + client-side short-name match, FQDN domain stripped), then calls `POST /api/machines/{id}/offboard`. **The Defender API has no machine delete — offboard is the destructive analogue.**
- **Best-effort:** API errors are logged, never block the GLPI operation. Gates in order: dry-run → **review/approval queue** (default on) → offboard.

**B. Findings sync (cron-driven).** A daily `CronTask` (`PluginDefendersyncSync::Sync`, registered in `hook.php`, dispatched as `cronSync()`) pulls per-computer machine metadata (`GET /api/machines/{id}`: riskScore, exposureLevel, lastSeen — enum strings, not numbers) and findings (`GET /api/machines/{id}/vulnerabilities` — **full CVE detail inline**, no per-vuln enrichment calls), caching them locally so page renders never call the API. Pagination follows `@odata.nextLink`.

## Differences vs NexposeSync (gotchas when porting fixes across)

- **Auth is OAuth2 client credentials** (Entra ID: tenant_id + client_id + client_secret, scope `<api_url>/.default`), not Basic Auth. Token cached per client instance, refreshed when <5 min remain (long cron passes outlive the ~1h token). Requires WindowsDefenderATP app permissions `Machine.Read.All` + `Machine.Offboard`.
- **Machine ids are hex strings**, not ints (`defender_machine_id varchar(64)`); the unmatched placeholder row uses `''`, not `0`.
- **Severities**: Critical/High/Medium/Low (columns `critical_count/high_count/medium_count/low_count`), computed from the findings list (the machine object has no counts). Nexpose's severe/moderate don't exist here.
- **risk_score / exposure_level are enum strings** (None/Informational/Low/Medium/High), aggregated with worst-of ranking, not `max(int)`.
- **No port/protocol** on findings; **no solution text** — the catalog stores the CVE `description` instead (column `description`, not `solution_summary`).
- **Proof comes from a separate endpoint.** Nexpose inlines `results[].proof`; Defender needs `GET /api/vulnerabilities/machinesVulnerabilities?$filter=machineId eq '...'` (installed software per CVE + fixing KB), which requires the EXTRA `Vulnerability.Read.All` permission. `fetchEvidence()` is best-effort: on failure it returns null, the sync continues, and stored proofs are left untouched (an empty map would wipe them).
- **Vuln ids ARE CVEs** (`defender_vuln_id` = "CVE-YYYY-NNNN"); external links go to MSRC + NVD (Nexpose linked Rapid7's DB).

## Architecture

```
defendersync/
├── setup.php                    version (1.0.x), hooks, cron note, prerequisites (curl)
├── hook.php                     install/uninstall — 6 tables + CronTask register/unregister
├── inc/
│   ├── config.class.php         singleton config + tab on Setup › General (+ pending-review UI)
│   ├── computerlistener.class.php  recycle/purge listeners, offboarding orchestration
│   ├── modelconfig.class.php    per-uninstall-model toggle (storage + form injection)
│   ├── review.class.php         approval queue for offboardings (add/list/approve/reject)
│   ├── sync.class.php           cron findings sync (machines + findings cache)
│   ├── security.class.php       Computer › Defender Security tab (findings view)
│   ├── vulnerability.class.php  global vulnerability list itemtype + reverse view
│   ├── exposure.class.php       pull API for other plugins (impact360 card)
│   ├── profile.class.php        2 plugin rights + Profile-form rights matrix
│   └── defenderapi.class.php    Defender for Endpoint API client (OAuth2, OData paging)
├── ajax/
│   ├── save.php                 save global config
│   ├── savemodel.php            save per-model toggle (immediate, not via model Save)
│   ├── validate.php             test connection without saving
│   ├── review.php               approve/reject a pending offboarding
│   └── syncnow.php              on-demand single-computer sync (Security tab button)
├── front/
│   ├── config.form.php          config form redirect
│   ├── vulnerability.php        vulnerability search list (menu: Assets)
│   └── vulnerability.form.php   one vulnerability + affected computers
└── locales/
```

Tables (6):
- `glpi_plugin_defendersync_configs` — singleton row: api_url, tenant_id, client_id, client_secret (GLPIKey-encrypted), ssl_verify, dry_run, review_queue_enabled, sync_enabled, sync_batch_size (0 = all), sync_cursor (batching resume point, 0 = pass done).
- `glpi_plugin_defendersync_models` — per-uninstall-model `enabled` flag.
- `glpi_plugin_defendersync_reviews` — pending-approval queue (computer_name, context, status, machine_ids).
- `glpi_plugin_defendersync_assets` — synced machine headline cache (risk_score/exposure_level strings, critical/high/medium/low/exploits counts, last_seen, match_status `matched`/`unmatched`/`ambiguous`; an unmatched check is a placeholder row with defender_machine_id = '').
- `glpi_plugin_defendersync_vulnerabilities` — vulnerability catalog, one row per CVE, **persisted across syncs**: cve, title, severity, cvss, exploitable (publicExploit), published, description.
- `glpi_plugin_defendersync_vulnerabilities_items` — N-N "Vulnerable Item" (unique vuln×computer): status `vulnerable`/`remediated` (flipped, kept as history; cron purges remediated rows after 30 days — `RETENTION_DAYS`), proof (installed software triggering the CVE + fixing KB, capped), first_seen/last_seen.

## Points specific to this project

- **Destructive external side effect.** Every code path that reaches `POST /api/machines/{id}/offboard` must stay behind its gate (per-model toggle or global config) and respect `dry_run`. When touching the listeners, re-verify both gates.
- **Recycle ≠ purge.** The uninstall plugin recycles by `update()`, not `purge()` — that's why the `plugin_uninstall_before` hook exists here; `PRE_ITEM_PURGE` alone misses recycles (lesson inherited from nexposesync 1.1.0).
- **Secrets:** the client secret is stored encrypted at rest via `GLPIKey` in the configs table. Never write it to the log; never echo it back into forms in clear.
- **Logging:** operations go to `GLPI_LOG_DIR/defendersync.log` (computer names, match results, offboardings, errors).
- **Soft dependency** on `pluginsGLPI/uninstall` — the plugin must keep working (purge path only) when the uninstall plugin is absent.
- **No local PHP** on the dev machine; `php -l` runs on the GLPI server / CI. Use PowerShell (the Bash tool fails here).

## Global rules (reminder)

The non-negotiables from [`../GLPI-Shared/CLAUDE.md`](../GLPI-Shared/CLAUDE.md) apply: GLPI 11 first, read before modify, minimal/reversible changes, preserve behavior, reuse GLPI mechanisms, never trust raw input. 95% validation workflow: [`../GLPI-Shared/rules/glpi-validation.md`](../GLPI-Shared/rules/glpi-validation.md).
