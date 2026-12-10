#!/usr/bin/env python3
"""
STARS - System.Web ASP.NET Remediation Status checker
=====================================================

A LOCAL, READ-ONLY checker for NemesIIS (CVE-2026-142748), the unauthenticated
RCE in classic ASP.NET on the .NET Framework.

This tool does NOT exploit anything and does NOT send any traffic to any server.
It runs on a Windows host *you administer* and inspects the on-disk version of
the ASP.NET engine assembly (System.Web.dll) -- the file that the December 8,
2026 .NET Framework security update replaces. It then compares that version
against the published fixed builds and reports VULNERABLE / PATCHED / UNKNOWN,
printing the file path and version it found as evidence.

Why the file version and not a network probe?
    Multiple advisories (Qualys, Bitdefender, vendor guidance) recommend keying
    off the file version of System.Web.dll rather than the installed-KB list,
    because a later cumulative update can supersede the December package. The
    only reliable, non-destructive signal is the engine's build number on disk.

What this tool deliberately does NOT do:
    * No requests to remote hosts, no "is it live" probing, no host lists.
    * No crafted/exploit payloads of any kind.
    * No rate-limit / IDS / firewall evasion.
    It is a defensive remediation-verification utility for assets you own.

Usage:
    python STARS.py                      # auto-discover on this Windows host
    python STARS.py --check-kb           # also list relevant installed hotfixes
    python STARS.py --check-running      # also flag live w3wp workers on an old engine
                                         #   (run elevated; catches "patched but not restarted")
    python STARS.py --dll "C:\\path\\System.Web.dll"   # check a specific file
    python STARS.py --version 4.8.4813.0 # evaluate a version string you read elsewhere
    python STARS.py --min-version 4.8.4813.0 --dll ...  # override the threshold

Exit codes:
    0  all discovered engines are PATCHED
    1  at least one engine is VULNERABLE
    2  status could not be determined (UNKNOWN / error / nothing found)

References (see README.md for the full list):
    Microsoft December 2026 Security Update Guide (authoritative mapping)
    CVE-2026-142748
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import re
import sys

# --- Known fixed builds -------------------------------------------------------
# "A System.Web.dll at or above the matching branch build is PATCHED."
#
# Source: December 8, 2026 .NET Framework security update coverage for
# CVE-2026-142748, as reported by multiple vendor write-ups citing Microsoft's
# KB file lists. ALWAYS re-confirm against Microsoft's Security Update Guide for
# your exact OS/SKU before acting -- the numbers below come from third-party
# summaries, not the MSRC advisory directly. Override at runtime with
# --min-version if Microsoft lists a different fixed build for your platform.
#
# Several lines are serviced on per-OS branches that occupy distinct build-number
# ranges, so a single global threshold would risk a false "patched" verdict
# (e.g. an unpatched Server 2019 build sitting above the Server 2016 fixed
# build). classify() therefore selects the branch by build-number range.
FIXED_BUILDS = {
    # .NET Framework 4.8 (System.Web.dll under v4.0.30319, FileVersion 4.8.4xxx)
    "4.8":              (4, 8, 4813, 0),
    # .NET Framework 4.8.1 (FileVersion 4.8.9xxx; Win11 26H2 on a 4.8.100xx branch)
    "4.8.1":            (4, 8, 9366, 0),
    "4.8.1-win11-26h2": (4, 8, 10011, 0),
    # .NET Framework 4.6.2 through 4.7.2 (FileVersion 4.7.xxxx) -- uniform build
    "4.6.2-4.7.2":      (4, 7, 4152, 0),
    # .NET Framework 3.5 (CLR2 System.Web.dll under v2.0.50727) -- per-OS branches
    "3.5-server2016":   (2, 0, 50727, 8990),   # Server 2016 / Windows 10 1607
    "3.5-server2019":   (2, 0, 50727, 9077),   # Server 2019 / Windows 10 1809
    "3.5-current":      (2, 0, 50727, 9192),   # other supported versions
}

VERIFY_NOTE = ("per-OS build inferred from range; confirm against Microsoft's "
               "advisory")

# Relevant December 2026 KB articles (informational only; --check-kb). The exact
# KB depends on Windows version/SKU -- consult Microsoft's advisory. These are
# the ones repeatedly cited for the .NET Framework fix.
RELEVANT_KBS = [
    "KB5137282", "KB5137287", "KB5137289", "KB5137290", "KB5137295",
    "KB5137284", "KB5139776", "KB5134786",
]


class Finding:
    def __init__(self, path, version, family, verdict, detail, kind="disk"):
        self.path = path
        self.version = version        # tuple[int,int,int,int] or None
        self.family = family
        self.verdict = verdict        # "PATCHED" | "VULNERABLE" | "UNKNOWN"
        self.detail = detail
        self.kind = kind              # "disk" | "running"


def vtext(v):
    return ".".join(str(x) for x in v) if v else "unknown"


_VER_RE = re.compile(r"\d+(?:\.\d+){1,3}")


def version_from_string(s):
    """Extract the leading numeric version from a (possibly decorated) string.

    Windows FileVersion often carries trailing text, e.g.
    '4.8.4761.0 built by: NET48REL1LAST_B'. We keep only the dotted number.
    """
    if not s:
        return None
    m = _VER_RE.match(s.strip())
    if not m:
        return None
    parts = [int(x) for x in m.group(0).split(".")]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


# --- Reading the file version (Windows, pure stdlib via ctypes) ---------------
def read_file_version(path):
    """Return (major, minor, build, rev) from a PE file's version resource, or None."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class VS_FIXEDFILEINFO(ctypes.Structure):
        _fields_ = [
            ("dwSignature", wintypes.DWORD),
            ("dwStrucVersion", wintypes.DWORD),
            ("dwFileVersionMS", wintypes.DWORD),
            ("dwFileVersionLS", wintypes.DWORD),
            ("dwProductVersionMS", wintypes.DWORD),
            ("dwProductVersionLS", wintypes.DWORD),
            ("dwFileFlagsMask", wintypes.DWORD),
            ("dwFileFlags", wintypes.DWORD),
            ("dwFileOS", wintypes.DWORD),
            ("dwFileType", wintypes.DWORD),
            ("dwFileSubtype", wintypes.DWORD),
            ("dwFileDateMS", wintypes.DWORD),
            ("dwFileDateLS", wintypes.DWORD),
        ]

    ver = ctypes.WinDLL("version")
    ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
    ver.VerQueryValueW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR,
                                   ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.UINT)]

    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return None
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(path, 0, size, buf):
        return None
    ptr = wintypes.LPVOID()
    length = wintypes.UINT()
    if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)):
        return None
    ffi = ctypes.cast(ptr, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
    ms, ls = ffi.dwFileVersionMS, ffi.dwFileVersionLS
    return ((ms >> 16) & 0xFFFF, ms & 0xFFFF, (ls >> 16) & 0xFFFF, ls & 0xFFFF)


# --- Verdict logic ------------------------------------------------------------
def classify(version, min_override=None):
    """Return (family, verdict, detail) for a System.Web.dll version tuple."""
    if not version:
        return ("unknown", "UNKNOWN", "could not read a version from the file")

    if min_override:
        ok = version >= min_override
        return ("(custom threshold)",
                "PATCHED" if ok else "VULNERABLE",
                "compared against --min-version %s" % vtext(min_override))

    major, minor, build = version[0], version[1], version[2]

    # Each entry resolves to a (family label, fixed-build threshold, note).
    fam = thr = None
    note = "fixed build for this line is %s"

    if (major, minor) == (4, 8):
        # Distinguish 4.8 (4.8.4xxx), 4.8.1 (4.8.9xxx) and the Win11 26H2
        # 4.8.1 branch (4.8.100xx) by the third version field.
        if build >= 10000:
            fam, thr = "4.8.1 (Windows 11 26H2 branch)", FIXED_BUILDS["4.8.1-win11-26h2"]
        elif build >= 9000:
            fam, thr = "4.8.1", FIXED_BUILDS["4.8.1"]
        else:
            fam, thr = "4.8", FIXED_BUILDS["4.8"]

    elif (major, minor) in {(4, 7), (4, 6)}:
        # 4.6.2 through 4.7.2 all land on the same fixed System.Web.dll build.
        fam, thr = "4.6.2-4.7.2", FIXED_BUILDS["4.6.2-4.7.2"]

    elif major == 2 and build == 50727:
        # .NET 3.5 (CLR2). The servicing build is the 4th field, and each OS
        # branch occupies a distinct range -- pick by range to avoid a false
        # "patched" when an unpatched host sits above another branch's build.
        servicing = version[3]
        if servicing < 9000:
            fam, thr = "3.5 (Server 2016 / Win10 1607 branch)", FIXED_BUILDS["3.5-server2016"]
        elif servicing < 9100:
            fam, thr = "3.5 (Server 2019 / Win10 1809 branch)", FIXED_BUILDS["3.5-server2019"]
        else:
            fam, thr = "3.5 (current branch)", FIXED_BUILDS["3.5-current"]
        note = "fixed build for this branch is %s; " + VERIFY_NOTE

    if thr is None:
        return ("unrecognized (%s)" % vtext(version), "UNKNOWN",
                "not a recognized ASP.NET engine line; verify manually")

    ok = version >= thr
    return (fam, "PATCHED" if ok else "VULNERABLE", note % vtext(thr))


# --- Discovery ----------------------------------------------------------------
def discover_engine_paths():
    windir = os.environ.get("WINDIR") or r"C:\Windows"
    roots = [os.path.join(windir, "Microsoft.NET", "Framework"),
             os.path.join(windir, "Microsoft.NET", "Framework64")]
    subdirs = ["v4.0.30319", "v2.0.50727"]
    found = []
    for root in roots:
        for sub in subdirs:
            p = os.path.join(root, sub, "System.Web.dll")
            if os.path.isfile(p):
                found.append(p)
    return found


def check_running_modules(min_override=None):
    """Inspect live w3wp.exe workers for the System.Web.dll they have loaded.

    A box can be patched on disk yet still run the old engine because existing
    IIS worker processes keep the pre-fix System.Web.dll mapped until the app
    pool is recycled or the server restarts. This returns Finding objects (one
    per worker that has the engine loaded) so a not-yet-restarted host is not
    reported as safe. Read-only; requires elevation to read other processes'
    modules. Windows only.
    """
    findings = []
    if os.name != "nt":
        return findings  # caller prints a skip note
    import subprocess

    ps = (
        "Get-Process -Name w3wp -ErrorAction SilentlyContinue | ForEach-Object { "
        "$p=$_; try { "
        "$p.Modules | Where-Object { $_.ModuleName -ieq 'System.Web.dll' } | "
        "ForEach-Object { \"$($p.Id)|$($_.FileName)|$($_.FileVersionInfo.FileVersion)\" } "
        "} catch { \"$($p.Id)|ACCESS_DENIED|\" } }"
    )
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=60)
    except Exception as exc:  # pragma: no cover
        return [Finding("w3wp enumeration", None, "running worker", "UNKNOWN",
                        "could not enumerate worker modules: %s" % exc,
                        kind="running")]

    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    for line in lines:
        parts = line.split("|")
        if len(parts) < 2:
            continue
        pid, fpath = parts[0], parts[1]
        rawver = parts[2] if len(parts) > 2 else ""
        label = "w3wp PID %s - loaded System.Web.dll" % pid
        if fpath == "ACCESS_DENIED":
            findings.append(Finding(label, None, "running worker", "UNKNOWN",
                                    "access denied reading this process; re-run "
                                    "from an elevated (Administrator) prompt",
                                    kind="running"))
            continue
        v = version_from_string(rawver)
        fam, verdict, detail = classify(v, min_override)
        label = "w3wp PID %s - loaded %s" % (pid, fpath)
        if verdict == "VULNERABLE":
            detail += (" -- a running worker is still using the pre-fix engine; "
                       "RESTART the server (or recycle the app pool) to load the "
                       "patched build")
        findings.append(Finding(label, v, fam, verdict, detail, kind="running"))
    return findings


def overall_verdict(findings):
    """Return (worst_verdict, exit_code) across all findings."""
    worst = "PATCHED" if findings else "UNKNOWN"
    for f in findings:
        if f.verdict == "VULNERABLE":
            worst = "VULNERABLE"
            break
        if f.verdict == "UNKNOWN" and worst != "VULNERABLE":
            worst = "UNKNOWN"
    return worst, {"PATCHED": 0, "VULNERABLE": 1, "UNKNOWN": 2}[worst]


def gather_kb():
    """Return {present: [...], available: bool, note?} for relevant hotfixes."""
    data = {"present": [], "available": True}
    if os.name != "nt":
        data["available"] = False
        data["note"] = "not running on Windows"
        return data
    import subprocess
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-HotFix | Select-Object -ExpandProperty HotFixID"],
            capture_output=True, text=True, timeout=60,
        )
        installed = {line.strip() for line in out.stdout.splitlines() if line.strip()}
    except Exception as exc:  # pragma: no cover
        data["available"] = False
        data["note"] = "could not enumerate hotfixes: %s" % exc
        return data
    data["present"] = [kb for kb in RELEVANT_KBS if kb in installed]
    return data


def check_kb():
    """Print relevant installed hotfixes (informational, read-only)."""
    data = gather_kb()
    if not data["available"]:
        print("\n[--check-kb] skipped: %s" % data.get("note", "unavailable"))
        return
    print("\nInstalled hotfixes relevant to the December 2026 .NET fix:")
    if data["present"]:
        for kb in data["present"]:
            print("  [present] %s" % kb)
    else:
        print("  none of the tracked KBs were found. This does NOT prove exposure")
        print("  (a superseding cumulative update may have replaced them) -- rely")
        print("  on the System.Web.dll verdict above and Microsoft's advisory.")


# --- Reporting ----------------------------------------------------------------
def report(findings):
    print("=" * 70)
    print("STARS - NemesIIS (CVE-2026-142748) remediation status")
    print("=" * 70)
    if not findings:
        print("No System.Web.dll engines were found to evaluate.")
        return 2

    for f in findings:
        print("\nEngine: %s" % f.path)
        print("  Source       : %s" % ("running worker process" if f.kind == "running"
                                        else "on-disk file"))
        print("  ASP.NET line : %s" % f.family)
        print("  File version : %s" % vtext(f.version))
        print("  Verdict      : %s" % f.verdict)
        print("  Detail       : %s" % f.detail)

    worst, _ = overall_verdict(findings)
    print("\n" + "-" * 70)
    print("Overall: %s" % worst)
    if worst == "VULNERABLE":
        print("Action: install the December 8, 2026 .NET Framework security update")
        print("        for this OS/SKU, then RESTART the server. Confirm against")
        print("        Microsoft's Security Update Guide for CVE-2026-142748.")
    elif worst == "UNKNOWN":
        print("Action: could not confirm automatically. Use --check-kb and verify")
        print("        the fixed build against Microsoft's advisory.")
    else:
        print("All discovered ASP.NET engines are at or above the fixed build.")
    print("-" * 70)

    return overall_verdict(findings)[1]


def build_json(findings, notes, kb_data):
    """Assemble the machine-readable result document."""
    worst, code = overall_verdict(findings)
    doc = {
        "tool": "STARS",
        "cve": "CVE-2026-142748",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc)
                                 .replace(microsecond=0).isoformat(),
        "host": platform.node(),
        "overall": worst,
        "exit_code": code,
        "findings": [
            {
                "source": "running-worker" if f.kind == "running" else "on-disk",
                "path": f.path,
                "aspnet_line": f.family,
                "version": vtext(f.version) if f.version else None,
                "verdict": f.verdict,
                "detail": f.detail,
            }
            for f in findings
        ],
        "notes": notes,
    }
    if kb_data is not None:
        doc["hotfixes"] = kb_data
    return doc


def parse_version_string(s):
    parts = s.strip().split(".")
    if not (2 <= len(parts) <= 4):
        raise argparse.ArgumentTypeError("version must look like 4.8.4813.0")
    nums = []
    for p in parts:
        if not p.isdigit():
            raise argparse.ArgumentTypeError("non-numeric component in version")
        nums.append(int(p))
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Local, read-only NemesIIS (CVE-2026-142748) patch-status checker. "
                    "Does not contact any remote host.")
    ap.add_argument("--dll", metavar="PATH",
                    help="check a specific System.Web.dll instead of auto-discovering")
    ap.add_argument("--version", type=parse_version_string, metavar="A.B.C.D",
                    help="evaluate a version string you read elsewhere (no file access)")
    ap.add_argument("--min-version", type=parse_version_string, metavar="A.B.C.D",
                    help="override the fixed-build threshold for the comparison")
    ap.add_argument("--check-kb", action="store_true",
                    help="also list relevant installed hotfixes (Windows only)")
    ap.add_argument("--check-running", action="store_true",
                    help="also inspect live w3wp.exe workers for a pre-fix engine "
                         "still loaded in memory (needs elevation; Windows only)")
    ap.add_argument("--json", action="store_true",
                    help="emit a machine-readable JSON document instead of the "
                         "human-readable report (for monitoring pipelines)")
    args = ap.parse_args(argv)

    findings = []
    notes = []

    if args.version is not None:
        fam, verdict, detail = classify(args.version, args.min_version)
        findings.append(Finding("(version supplied on command line)",
                                 args.version, fam, verdict, detail))
    else:
        if args.dll:
            paths = [args.dll]
        elif os.name != "nt":
            msg = ("this checker reads the local Windows .NET engine; on a "
                   "non-Windows host, pass --dll <path> or --version A.B.C.D")
            if args.json:
                notes.append(msg)
                paths = []
            else:
                print("STARS: " + msg)
                return 2
        else:
            paths = discover_engine_paths()

        for path in paths:
            if not os.path.isfile(path):
                findings.append(Finding(path, None, "unknown", "UNKNOWN",
                                        "file not found"))
                continue
            v = read_file_version(path)
            fam, verdict, detail = classify(v, args.min_version)
            findings.append(Finding(path, v, fam, verdict, detail))

    if args.check_running:
        if os.name != "nt":
            notes.append("--check-running skipped: not running on Windows")
        else:
            running = check_running_modules(args.min_version)
            if running:
                findings.extend(running)
            else:
                notes.append("--check-running: no running w3wp.exe workers have "
                             "System.Web.dll loaded (nothing to recycle)")

    if args.json:
        kb_data = gather_kb() if args.check_kb else None
        print(json.dumps(build_json(findings, notes, kb_data), indent=2))
        return overall_verdict(findings)[1]

    for n in notes:
        print("[note] %s" % n)
    code = report(findings)
    if args.check_kb:
        check_kb()
    return code


if __name__ == "__main__":
    sys.exit(main())
