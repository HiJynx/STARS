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
import os
import sys

# --- Known fixed builds -------------------------------------------------------
# "A System.Web.dll at or above this build on the given line is PATCHED."
# Source: December 8, 2026 .NET Framework security update coverage. ALWAYS
# re-confirm against Microsoft's Security Update Guide for your exact OS/SKU --
# vendor sources disagreed on some KB numbers, so treat these as a floor and
# verify. Override at runtime with --min-version if Microsoft lists a different
# fixed build for your platform.
FIXED_BUILDS = {
    "4.8.1": (4, 8, 9366, 0),   # .NET Framework 4.8.1
    "4.8":   (4, 8, 4813, 0),   # .NET Framework 4.8
}

# Relevant December 2026 KB articles (informational only; --check-kb). The exact
# KB depends on Windows version/SKU -- consult Microsoft's advisory. These are
# the ones repeatedly cited for the .NET Framework fix.
RELEVANT_KBS = [
    "KB5137282", "KB5137287", "KB5137289", "KB5137295",
    "KB5137284", "KB5139776", "KB5134786",
]


class Finding:
    def __init__(self, path, version, family, verdict, detail):
        self.path = path
        self.version = version        # tuple[int,int,int,int] or None
        self.family = family
        self.verdict = verdict        # "PATCHED" | "VULNERABLE" | "UNKNOWN"
        self.detail = detail


def vtext(v):
    return ".".join(str(x) for x in v) if v else "unknown"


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

    if (major, minor) == (4, 8):
        # 4.8.1 engines carry a 9xxx build; 4.8 engines a 4xxx build.
        if build >= 9000:
            thr = FIXED_BUILDS["4.8.1"]
            fam = "4.8.1"
        else:
            thr = FIXED_BUILDS["4.8"]
            fam = "4.8"
        ok = version >= thr
        return (fam,
                "PATCHED" if ok else "VULNERABLE",
                "fixed build for %s is %s" % (fam, vtext(thr)))

    if (major, minor) in {(4, 7), (4, 6)}:
        return ("4.6.2-4.7.2", "UNKNOWN",
                "this line is serviced by the OS cumulative update; the exact "
                "fixed build is not baked into this tool. Verify via --check-kb "
                "and Microsoft's advisory.")

    if major == 2:
        return ("3.5 / 2.0", "UNKNOWN",
                "serviced by the OS cumulative update; verify via --check-kb "
                "and Microsoft's advisory.")

    return ("unrecognized (%s)" % vtext(version), "UNKNOWN",
            "not a recognized ASP.NET engine line; verify manually")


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


def check_kb():
    """Print relevant installed hotfixes (informational, read-only)."""
    if os.name != "nt":
        print("  [--check-kb] skipped: not running on Windows.")
        return
    import subprocess
    print("\nInstalled hotfixes relevant to the December 2026 .NET fix:")
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-HotFix | Select-Object -ExpandProperty HotFixID"],
            capture_output=True, text=True, timeout=60,
        )
        installed = {line.strip() for line in out.stdout.splitlines() if line.strip()}
    except Exception as exc:  # pragma: no cover
        print("  could not enumerate hotfixes: %s" % exc)
        return
    any_hit = False
    for kb in RELEVANT_KBS:
        if kb in installed:
            any_hit = True
            print("  [present] %s" % kb)
    if not any_hit:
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

    worst = "PATCHED"
    for f in findings:
        print("\nEngine: %s" % f.path)
        print("  ASP.NET line : %s" % f.family)
        print("  File version : %s" % vtext(f.version))
        print("  Verdict      : %s" % f.verdict)
        print("  Detail       : %s" % f.detail)
        if f.verdict == "VULNERABLE":
            worst = "VULNERABLE"
        elif f.verdict == "UNKNOWN" and worst != "VULNERABLE":
            worst = "UNKNOWN"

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

    return {"PATCHED": 0, "VULNERABLE": 1, "UNKNOWN": 2}[worst]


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
    args = ap.parse_args(argv)

    findings = []

    if args.version is not None:
        fam, verdict, detail = classify(args.version, args.min_version)
        findings.append(Finding("(version supplied on command line)",
                                 args.version, fam, verdict, detail))
    else:
        if args.dll:
            paths = [args.dll]
        else:
            if os.name != "nt":
                print("This checker reads the local Windows .NET engine. On a "
                      "non-Windows host, pass --dll <path> or --version A.B.C.D.")
                return 2
            paths = discover_engine_paths()

        for path in paths:
            if not os.path.isfile(path):
                findings.append(Finding(path, None, "unknown", "UNKNOWN",
                                        "file not found"))
                continue
            v = read_file_version(path)
            fam, verdict, detail = classify(v, args.min_version)
            findings.append(Finding(path, v, fam, verdict, detail))

    code = report(findings)
    if args.check_kb:
        check_kb()
    return code


if __name__ == "__main__":
    sys.exit(main())
