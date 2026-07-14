# DefenderSync — GLPI plugin

Keeps **Microsoft Defender for Endpoint** in sync with GLPI: when a computer is retired in GLPI (status updated with an uninstall model such as **Recycle** or **Spare**, or purged from the trash), the matching machine is **offboarded** from Defender so it stops reporting on hardware that no longer exists. A daily cron also pulls each computer's Defender risk score and vulnerability findings into GLPI (Computer › **Defender Security** tab + a global vulnerability list under Assets).

> ⏸️ **Offboarding is currently PARKED.** Machine removal is not permitted on our Defender tenant yet, so the entire offboarding side (recycle/purge listeners, per-model toggle, approval queue) is disabled behind the `PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED` flag in `setup.php` (set to `false`). **Only the findings sync is active.** Flip the flag to `true` to restore it — the code, tables and endpoints are all still in place. The sections below describe the offboarding behaviour as it works once re-enabled.

> The Defender API has no "delete machine" — **offboarding** is the destructive analogue. An offboarded device stops sending data and ages out of the Defender console after the retention period.

## What triggers an offboarding

| Action in GLPI | What happens | Gate |
|---|---|---|
| A computer's status is updated by applying an **uninstall model** (e.g. *Recycle*, *Spare*) via the `uninstall` plugin | The plugin looks up the computer in Defender and offboards the matching machine(s) | The **"Offboard the matching machine from Defender"** toggle must be enabled **on that specific model** (off by default) |
| A computer is **purged** directly from the trash | Same offboarding, no model involved | Global plugin configuration only |

Matching is done **by hostname**: the plugin searches Defender for machines whose `computerDnsName` equals the GLPI computer name (the FQDN domain is stripped, so `pc12345.corp.example.com` in Defender matches `PC12345` in GLPI). If no machine matches, nothing happens.

Offboarding is **best-effort**: if the Defender API is unreachable or returns an error, the GLPI operation (recycle/purge) still completes; the error is only logged and shown as a warning.

## Setup

1. **Register an Entra application** (Azure portal › Microsoft Entra ID › App registrations):
   - API permissions (type **Application**) on **WindowsDefenderATP**: `Machine.Read.All` (findings sync), `Vulnerability.Read.All` (optional — per-finding detection proof: which installed software triggers each CVE) and `Machine.Offboard` (offboarding — not needed while offboarding is parked). Grant admin consent.
   - Create a **client secret**.
2. **Configure the plugin** — *Setup > General > DefenderSync* tab:
   - **Tenant ID**, **Client ID** and **Client secret** (stored encrypted). **API URL** only needs changing for a geo endpoint (`api-eu`, `api-us`, `api-uk`, …). Use **Test connection** to validate.
   - **Dry-run mode** — logs what *would* be offboarded without calling Defender. Recommended for the first days after enabling.
   - **Approval queue** — see below.
3. **Enable it per model** — open each uninstall model (*Templates* page of the uninstall plugin, e.g. your *Recycle* and *Spare* models) and switch on **"Offboard the matching machine from Defender when this model is applied"**. The switch saves immediately. Models without the toggle enabled are ignored.

## Approval queue (enabled by default)

When **"Enable approval queue before offboarding"** is checked, offboardings are **not sent to Defender immediately**. They are queued, and a **Pending approvals** list appears on the DefenderSync configuration tab where an administrator can **Approve** (machine is offboarded) or **Reject** (nothing happens) each entry. Uncheck the option to offboard immediately without review.

## Findings sync (cron)

A daily automatic action (`PluginDefendersyncSync`) pulls, per computer:

- the machine headline (**risk score**, **exposure level**, **last seen**) from `GET /api/machines/{id}`;
- the CVE findings from `GET /api/machines/{id}/vulnerabilities` (detail is inline — severity, CVSS, public exploit, description);
- the per-finding **detection proof** from `GET /api/vulnerabilities/machinesVulnerabilities` — the installed software (vendor, product, version) that triggers each CVE, plus the fixing KB. Shown as a *Proof* column on the vulnerability page's affected-computers list. Optional: needs `Vulnerability.Read.All`; without it the sync still runs and proof stays empty.

Everything is cached locally — page renders **never** call the Defender API. Findings that disappear from Defender flip to *Remediated* and are kept as history for 30 days. The **Sync now** button on the Computer › Defender Security tab refreshes one host on demand. A batch size can be set to spread large fleets across several cron runs (API rate-limit friendly).

## Everyday usage (technicians)

Nothing changes in your workflow: retire the computer as usual by applying the *Recycle* or *Spare* uninstall model. The Defender cleanup happens automatically in the background (or lands in the approval queue). If the Defender side fails you'll see a non-blocking warning — the GLPI operation is never rolled back.

## Auditing

Every decision (match found / not found, skipped because disabled, dry-run, queued, offboarded, errors) is written with the computer name and acting user to:

```
<GLPI log dir>/defendersync.log
```

## Requirements & notes

- GLPI 11, PHP `curl` extension, an Entra app registration with the `WindowsDefenderATP` application permissions above.
- The recycle path requires the **`uninstall`** plugin; without it, only the direct-purge path works.
- Offboarding stops the device's Defender protection reporting — that's why the per-model toggle defaults to **off** and the approval queue defaults to **on**.
