# DefenderSync — GLPI plugin

Keeps **Microsoft Defender for Endpoint** in sync with GLPI: when a computer is retired in GLPI (status updated with an uninstall model such as **Recycle** or **Spare**, or purged from the trash), the matching machine is **offboarded** from Defender so it stops reporting on hardware that no longer exists. A daily cron also pulls each computer's Defender risk score and vulnerability findings into GLPI (Computer › **Defender Security** tab + a global vulnerability list under Assets). Since **1.4.0**, a second, optional daily job inventories the **local AI agents** (and their MCP servers) that Defender discovers on devices (Computer › **AI agents** tab + two lists under Assets): see [AI agent inventory](#ai-agent-inventory-140).

Current version: **1.4.0** (GLPI 11).

> ⏸️ **Offboarding is currently PARKED.** Machine removal is not permitted on every Defender tenant yet, so the entire offboarding side (recycle/purge listeners, per-model toggle, approval queue) is disabled behind the `PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED` flag in `setup.php` (set to `false`). **Only the findings sync and the AI agent inventory are active.** Flip the flag to `true` to restore it — the code, tables and endpoints are all still in place. The sections below describe the offboarding behaviour as it works once re-enabled.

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
   - For the AI agent inventory only: API permission (type **Application**) on **Microsoft Graph** (a different API from WindowsDefenderATP, same app registration and secret): `ThreatHunting.Read.All`. Grant admin consent. It gives read access to **all** advanced hunting tables, not only the AI agent one.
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

## AI agent inventory (1.4.0)

A separate daily automatic action, **`AgentSync`**, reads the local AI agents (coding assistants, desktop agents...) and their **MCP servers** that Defender for Endpoint discovers on devices. It runs **one** advanced hunting query on the Defender XDR `AgentsInfo` table (records of the **last 30 days**) through Microsoft Graph (`POST /v1.0/security/runHuntingQuery`), and caches the result in GLPI. Page renders never call Microsoft.

**Where to see it** (right *AI agent inventory* = `plugin_defendersync_agent`, READ, granted to Super-Admin on install; set it on the other profiles from the Profile form):

- Assets › **AI agents** (default view: present agents) and Assets › **AI agent MCP servers**; each row opens a detail page with the same agent on other computers / the same MCP server elsewhere.
- Computer › **AI agents** tab: summary tiles, present agents, their MCP servers, history of agents no longer reported. Lists are entity-restricted through the linked computer's entity; agents not linked to a computer sit in the root entity.
- **Local risk (DefenderSync)** (none / low / medium / high) is a plugin heuristic from auto-approve, untrusted host process, a credential found in an MCP launch config, an insecure (plain http/ws) remote MCP server, and MCP presence. It is **not** Microsoft's risk level (that one needs Microsoft 365 E7 / Agent 365).

**Prerequisites:**

- The Microsoft Graph permission `ThreatHunting.Read.All` (Setup step 1).
- Defender for Endpoint **Plan 2** (included in Microsoft 365 E5; MDATP_XPLAT for macOS). Commercial cloud only.
- Local AI agent discovery is documented by Microsoft for **Windows client** devices (Defender Antivirus platform 4.18.26090.9 or later) and **macOS** (Defender for Endpoint 101.26072.0017 or later), in active mode. **Windows Server is not confirmed** by Microsoft's documentation (even with Defender for Servers), and **Linux is not covered**: a server with no agent row is "unknown", not "clean".

**Enabling:** *Setup > General > DefenderSync*, section **AI agent inventory (Microsoft Graph)**:

1. Click **Test AI agent access**: it checks the Graph token, the permission, the `AgentsInfo` columns, and counts the local agent installs of the last 30 days. Nothing is saved. "0 installs" usually means the discovery prerequisites above are not met.
2. Tick **Enable the daily AI agent inventory sync** and save. Run it once from *Setup > Automatic actions > AgentSync > Execute* if you do not want to wait for the night. There is no per-computer "Sync now".
3. A health banner ("DefenderSync AI agents") appears on the config section, the lists and the tab when the last run failed or is too old. A missing permission fails only this job, never the findings sync.

**Agent statuses:** *Active* / *Blocked* (present), *Uninstalled* / *Deleted* (Defender said so), *Absent* = **not reported by Defender for 29+ days** (inferred by the plugin, see below). Retired agents and removed MCP servers are kept as history for 90 days, then purged.

**Absent marking: dry-run and one-shot approval.** An agent that disappears from Defender's 30-day answer is marked *Absent* only when all of these hold:

- its last Defender record is older than 29 days (a recently reported agent missing from the answer means the answer is wrong: it is logged, not marked);
- the run was complete and its answer not empty, and the previous agent run was healthy (so **the first run after the upgrade or after enabling marks nothing**);
- no more than 25 % of the present agents (from 5 agents up) would change, and never all of them;
- **Dry run** (on by default) is off.

With dry-run on, the config section shows how many agents *would* be marked. When the cap refuses a change you believe is real (dry-run off), the section shows the refused count and an **Approve marking N agent(s) absent once** button: the approval applies once, at the next agent run, and only if the count is still the same; otherwise it is dropped.

**What is redacted, what is never read:**

- MCP launch commands and endpoints are **redacted before storage** (credential flags such as `--api-key`, `TOKEN=...` assignments, `Authorization` headers, user:password and query strings in URLs, known token shapes such as `sk-...`, `ghp_...`, JWTs, private keys, long random values). They are never written to the log. A redacted credential is itself flagged as a risk ("Credential in MCP config"): a secret sits in clear in a local config on that device.
- Never requested from Microsoft: agent instructions, descriptions, permissions, owners, sharing, memory, MCP credential fields, and the raw agent blob. The log holds counts and row ids only, never agent names, accounts, device names, commands or endpoints.

**Out of scope:** cloud agents (Copilot Studio, Foundry...: only `LocalAgents` are read), Microsoft's own agent risk level (E7 / Agent 365), native Linux, and Windows Server until Microsoft documents discovery there. More than 20 000 agent installs makes the run fail (no paging yet).

## Everyday usage (technicians)

Nothing changes in your workflow: retire the computer as usual by applying the *Recycle* or *Spare* uninstall model. The Defender cleanup happens automatically in the background (or lands in the approval queue). If the Defender side fails you'll see a non-blocking warning — the GLPI operation is never rolled back.

## Auditing

Every decision (match found / not found, skipped because disabled, dry-run, queued, offboarded, errors) is written with the computer name and acting user to:

```
<GLPI log dir>/defendersync.log
```

## Requirements & notes

- GLPI 11, PHP `curl` extension, an Entra app registration with the `WindowsDefenderATP` application permissions above (plus Microsoft Graph `ThreatHunting.Read.All` for the AI agent inventory).
- The recycle path requires the **`uninstall`** plugin; without it, only the direct-purge path works.
- Offboarding stops the device's Defender protection reporting — that's why the per-model toggle defaults to **off** and the approval queue defaults to **on**.
