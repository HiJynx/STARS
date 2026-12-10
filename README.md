# STARS — System.Web ASP.NET Remediation Status checker

A **local, read-only** patch-status checker for **NemesIIS (CVE-2026-142748)**, the
unauthenticated remote code execution vulnerability in classic ASP.NET on the
.NET Framework.

STARS answers one question on a server **you administer**:

> Is the ASP.NET engine on this box still on a pre-fix build, or has the
> December 8, 2026 .NET Framework security update been applied?

It does this by reading the on-disk version of `System.Web.dll` — the assembly
the fix actually replaces — and comparing it against the published fixed builds.

## What STARS does *not* do

This is a **defensive remediation-verification** utility. It is intentionally
*not* an exploit or a scanner:

- ❌ It sends **no traffic** to any remote host. No probing, no host lists.
- ❌ It sends **no crafted or exploit payloads** and never triggers the vulnerable code path.
- ❌ It has **no rate-limit / IDS / firewall evasion** of any kind.
- ✅ It only **reads a file version** (and, optionally, lists installed hotfixes or inspects loaded modules) on the local machine.

If you want to know whether a host is vulnerable, the safe and reliable answer is
the engine's build number — not running code on the target to find out. STARS is
built around that principle, so you can run it on your own fleet and trust the
result without putting a production server at risk.

> **Authorization:** Run STARS only on systems you own or are explicitly
> authorized to assess. Although it is read-only, it inspects system files and
> installed-update metadata.

## Background: CVE-2026-142748 ("NemesIIS")

- **What it is:** A critical (CVSS 9.8), **unauthenticated RCE** in the ASP.NET
  dynamic compilation pipeline (CWE-94, code injection). A single crafted HTTP
  request can be enough to run code on the server.
- **Affected:** IIS servers with classic ASP.NET enabled on **.NET Framework 3.5**
  and **4.6.2 through 4.8.1**. **ASP.NET Core / .NET 5+ are not affected.**
- **Status:** Patched in Microsoft's **December 8, 2026** Patch Tuesday (listed
  under .NET Framework). Added to CISA's Known Exploited Vulnerabilities catalog
  on December 9, 2026; exploitation observed in the wild.
- **Fix:** Install the December 8, 2026 .NET Framework security update for your
  Windows version and **restart** the server. Also patch third-party ASP.NET apps.

### Fixed builds this tool checks against

| ASP.NET line | `System.Web.dll` fixed build (at or above = patched) |
|---|---|
| .NET Framework 4.8 | `4.8.4813.0` |
| .NET Framework 4.8.1 | `4.8.9366.0` (Windows 11 26H2: `4.8.10011.0`) |
| .NET Framework 4.6.2 – 4.7.2 | `4.7.4152.0` |
| .NET Framework 3.5 — Server 2016 / Win10 1607 | `2.0.50727.8990` |
| .NET Framework 3.5 — Server 2019 / Win10 1809 | `2.0.50727.9077` |
| .NET Framework 3.5 — other supported versions | `2.0.50727.9192` |

Several lines are serviced on **per-OS branches** that occupy different
build-number ranges. STARS picks the matching branch by range rather than using a
single global threshold, so an unpatched host that happens to sit above a
*different* branch's fixed build is still correctly flagged `VULNERABLE`.

> These build numbers come from third-party advisories citing Microsoft's KB file
> lists, not the MSRC advisory directly, and a later cumulative update can
> supersede the December package. **Always confirm against Microsoft's Security
> Update Guide** for your exact OS/SKU. You can override the threshold with
> `--min-version` if Microsoft lists a different fixed build for your platform.

## Requirements

- Python 3.6+
- Windows, for auto-discovery and file-version reading (uses only the standard
  library via `ctypes`). The `--version` evaluation mode runs on any OS.
- `--check-running` and `--check-kb` shell out to PowerShell; `--check-running`
  additionally needs an **elevated** prompt to read other processes' modules.

## Usage

```bash
# Auto-discover the .NET engines on this Windows host and report status
python STARS.py

# Also list relevant installed hotfixes (informational)
python STARS.py --check-kb

# Also flag live IIS workers still running a pre-fix engine in memory
# (catches "patched on disk but never restarted"; run from an elevated prompt)
python STARS.py --check-running

# Emit machine-readable JSON for a monitoring pipeline (combinable with the above)
python STARS.py --check-running --check-kb --json

# Check one specific assembly
python STARS.py --dll "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"

# Evaluate a version string you read elsewhere (no file access; runs anywhere)
python STARS.py --version 4.8.4813.0

# Override the fixed-build threshold
python STARS.py --min-version 4.8.4813.0 --dll "...\System.Web.dll"
```

### Interpreting the result

| Verdict | Meaning |
|---|---|
| `PATCHED` | The engine build is at or above the fixed build for its line/branch. |
| `VULNERABLE` | The engine build predates the fix — install the update and restart. |
| `UNKNOWN` | Could not confirm automatically (unrecognized line or file missing). Use `--check-kb` and verify against Microsoft's advisory. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | All discovered engines are **PATCHED** |
| `1` | At least one engine is **VULNERABLE** |
| `2` | Status **UNKNOWN** / nothing found / error |

This makes STARS easy to drop into a configuration-management or monitoring check.

### JSON output (`--json`)

For pipelines, `--json` emits a single JSON document to stdout instead of the
human report. Informational messages are carried in a `notes` array rather than
printed, so stdout is always valid JSON. The process exit code still follows the
0/1/2 convention, and the same value is mirrored as `exit_code` in the document.

```json
{
  "tool": "STARS",
  "cve": "CVE-2026-142748",
  "generated_utc": "2026-12-10T03:11:46+00:00",
  "host": "WEB01",
  "overall": "VULNERABLE",
  "exit_code": 1,
  "findings": [
    {
      "source": "on-disk",
      "path": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll",
      "aspnet_line": "4.8",
      "version": "4.8.4700.0",
      "verdict": "VULNERABLE",
      "detail": "fixed build for this line is 4.8.4813.0"
    }
  ],
  "notes": [],
  "hotfixes": { "present": ["KB5137287"], "available": true }
}
```

`source` is `on-disk` for discovered/`--dll`/`--version` engines and
`running-worker` for `--check-running` findings. The `hotfixes` key appears only
when `--check-kb` is passed.

## How verification works

The December 2026 fix ships as a new `System.Web.dll`. Checking the **file
version** is more reliable than checking the installed-KB list, because a later
cumulative update can replace the December package while leaving the KB absent
from `Get-HotFix`. STARS therefore:

1. Locates `System.Web.dll` under
   `…\Microsoft.NET\Framework\` and `…\Framework64\` (both `v4.0.30319` and
   `v2.0.50727`).
2. Reads the file's version resource.
3. Determines the ASP.NET line **and OS servicing branch** from the version, and
   compares against that branch's fixed build.
4. Reports the worst status across all engines found.

`--check-kb` is offered as a secondary, informational signal only.

### `--check-running`: catching "patched but not restarted"

Updating the file on disk is not enough on its own. Running IIS worker processes
(`w3wp.exe`) keep the old `System.Web.dll` mapped in memory until the app pool is
recycled or the server restarts — so a freshly patched box can stay exploitable
until it is bounced.

With `--check-running`, STARS enumerates live `w3wp.exe` workers, reads the
`System.Web.dll` each one actually has loaded, and runs those versions through the
same verdict logic. A worker still on a pre-fix build is reported as `VULNERABLE`
and folded into the overall result, with guidance to **restart the server / recycle
the app pool**. This is read-only, but reading another process's loaded modules
requires an **elevated (Administrator)** prompt; workers it cannot open are
reported as `UNKNOWN` with that hint.

## References

- [CVE-2026-142748 — Help Net Security (Dec 2026 Patch Tuesday)](https://www.helpnetsecurity.com/2026/12/09/nemesiis-cve-2026-142748-december-2026-patch-tuesday/)
- [Huntress — NemesIIS exploitation of IIS/ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [watchTowr — NemesIIS RCE intelligence](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/)
- [CERT-EU advisory 2026-024](https://www.cert.europa.eu/publications/security-advisories/2026-024/)
- [Qualys — find and fix exploited ASP.NET servers](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
- [Bitdefender technical advisory](https://www.bitdefender.com/en-au/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748)
- [Richard Hicks — NemesIIS per-OS KB/build mapping (NDES)](https://directaccess.richardhicks.com/2026/12/09/nemesiis-and-microsoft-ndes-patch-now/)
- [Outpost24 — December 2026 Patch Tuesday IIS fixes](https://outpost24.com/blog/december-2026-patch-tuesday-iis-fixes/)
- [Wiz — CVE-2026-142748 overview](https://www.wiz.io/blog/cve-2026-142748-asp-net-framework-remote-code-execution-vulnerability)
- Microsoft Security Update Guide — **the authoritative KB/fixed-build mapping for your OS/SKU**

## License

Provided as-is for defensive use. Verify results against Microsoft's official
advisory before making remediation decisions.
