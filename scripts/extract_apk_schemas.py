#!/usr/bin/env python3
"""Decompile APK(s) in apk/ with portable JADX and extract Google Wifi API schemas."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_APK_DIR = ROOT_DIR / "apk"
DEFAULT_WORK_DIR = ROOT_DIR / "work"
DEFAULT_OUTPUT_PATH = ROOT_DIR / "schemas" / "extracted_schemas.json"
DEFAULT_JADX_EXE = ROOT_DIR / "tools" / "jadx" / "bin" / ("jadx.bat" if os.name == "nt" else "jadx")

ARCHIVE_EXTENSIONS = {".apk", ".apkm", ".xapk", ".zip"}
DEFAULT_TARGET_TERMS = [
    "dnsConfig",
    "portForwarding",
    "staticIp",
    "ipv6",
    "upnpConfig",
    "guestWirelessConfig",
    "wirelessConfig",
    "lanAddresses",
    "meshNetwork",
    "bridgeMode",
    "defaultPrioritizedStation",
    "google.wirelessaccess.accesspoints",
    "google.wirelessaccess.accesspoints.v2",
    "accesspoints.googleapis.com",
    "googlehomefoyer-pa.googleapis.com",
    "UpdateDns",
    "UpdateDnsConfig",
    "CreatePortForwarding",
    "DeletePortForwarding",
    "CreateExposedPort",
    "DeleteExposedPort",
    "UpdateUpnpConfig",
    "UpdateIpv6",
    "UpdateIpv6Config",
    "UpdateStaticIp",
    "UpdateStationStaticIp",
    "UpdateStationName",
    "UpdateLanAddresses",
    "UpdateBridgeMode",
    "UpdateMeshNetwork",
    "UpdateWpa3",
    "UpdateSpectrumConfig",
    "UpdatePrimaryWirelessConfig",
    "UpdateGuestWirelessConfig",
    "UpdateGuestNetworkPskVisibility",
    "EnableLocalSpeedTest",
    "StartMeshSpeedTest",
    "StartWanSpeedTest",
    "StartWifiblasterSpeedTest",
    "UpdatePrioritizedStation",
    "DeletePrioritizedStation",
]

_KEY_RE = re.compile(r'@Key\(\s*"([^"]+)"\s*\)')
_FIELD_RE = re.compile(
    r"\b(?:private|public|protected)\s+(?:static\s+)?(?:final\s+)?"
    r"([A-Za-z0-9_<>,.\[\]\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)"
)
_ENUM_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\s*(?:\(|,|;)")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def discover_archives(apk_dir: Path) -> list[Path]:
    if not apk_dir.exists():
        return []
    return sorted(
        p for p in apk_dir.iterdir() if p.is_file() and p.suffix.lower() in ARCHIVE_EXTENSIONS
    )


def _apk_has_dex(apk_path: Path) -> bool:
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            return any(name.lower().endswith(".dex") for name in zf.namelist())
    except zipfile.BadZipFile:
        return False


def prepare_apk_inputs(archive: Path, work_dir: Path) -> list[Path]:
    """Return DEX-containing APK file paths to feed to JADX."""
    if archive.suffix.lower() == ".apk":
        return [archive]

    unpacked_dir = work_dir / "unpacked" / archive.stem
    unpacked_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "r") as zf:
        apk_members = [m for m in zf.namelist() if m.lower().endswith(".apk")]
        if not apk_members:
            raise ValueError(f"No .apk entries found inside bundle {archive}")
        extracted: list[Path] = []
        for member in apk_members:
            target = unpacked_dir / Path(member).name
            if not target.exists():
                with zf.open(member, "r") as src, target.open("wb") as dst:
                    dst.write(src.read())
            if _apk_has_dex(target):
                extracted.append(target)
    if not extracted:
        raise ValueError(f"No DEX-containing .apk entries found inside bundle {archive}")
    return sorted(extracted)


def get_jadx_version(jadx_exe: Path) -> str:
    if not jadx_exe.exists():
        return "missing"
    res = subprocess.run(
        [str(jadx_exe), "--version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return (res.stdout or res.stderr).strip() or "unknown"


def decompile_archive(
    archive: Path,
    apk_inputs: list[Path],
    work_dir: Path,
    jadx_exe: Path,
    *,
    with_res: bool = False,
) -> tuple[Path, str, bool]:
    """Decompile APK input(s) into work/decompiled/<stem>/ with SHA-256 caching."""
    digest = sha256_file(archive)
    out_dir = work_dir / "decompiled" / archive.stem
    marker = out_dir / ".sha256"
    if marker.exists() and marker.read_text(encoding="utf-8").strip() == digest:
        return out_dir, digest, True

    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [str(jadx_exe), "--threads-count", "4", "-d", str(out_dir)]
    if not with_res:
        cmd.append("--no-res")
    cmd.extend(str(p) for p in apk_inputs)
    env = os.environ.copy()
    env.setdefault("JAVA_OPTS", "-Xmx6G")
    res = subprocess.run(cmd, env=env, check=False)
    java_count = sum(1 for _ in out_dir.rglob("*.java"))
    if java_count == 0:
        raise RuntimeError(f"JADX produced 0 Java files (exit code {res.returncode})")
    marker.write_text(digest, encoding="utf-8")
    return out_dir, digest, False


def scan_decompiled_tree(
    root_dir: Path,
    target_terms: list[str] | None = None,
    *,
    context_lines: int = 2,
    max_matches_per_term: int = 40,
) -> dict[str, Any]:
    """Scan decompiled Java/Kotlin files for API endpoint terms and schema hints."""
    terms = target_terms or DEFAULT_TARGET_TERMS
    matches: dict[str, list[dict[str, Any]]] = {t: [] for t in terms}

    source_files = sorted(
        p for p in root_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".java", ".kt"}
    )
    for src in source_files:
        try:
            text = src.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        matched_terms = [t for t in terms if t in text and len(matches[t]) < max_matches_per_term]
        if not matched_terms:
            continue

        lines = text.splitlines()
        rel_path = src.relative_to(root_dir).as_posix()
        keys = sorted(set(_KEY_RE.findall(text)))[:50]
        fields = [
            f"{m.group(1).strip()} {m.group(2)}"
            for m in _FIELD_RE.finditer(text)
            if len(m.group(1).strip()) < 60
        ][:50]
        enums = sorted(set(_ENUM_RE.findall(text)))[:30]

        for term in matched_terms:
            snippets: list[dict[str, Any]] = []
            for idx, line in enumerate(lines):
                if term in line:
                    start = max(0, idx - context_lines)
                    end = min(len(lines), idx + context_lines + 1)
                    snippets.append(
                        {
                            "line": idx + 1,
                            "context": "\n".join(lines[start:end]),
                        }
                    )
                    if len(snippets) >= 5:
                        break
            matches[term].append(
                {
                    "file": rel_path,
                    "json_keys": keys,
                    "fields": fields,
                    "enums": enums,
                    "snippets": snippets,
                }
            )

    unresolved = [t for t in terms if not matches[t]]
    return {
        "scanned_files": len(source_files),
        "matches": matches,
        "unresolved_terms": unresolved,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract Google Wifi API endpoint schemas from APK(s) using JADX."
    )
    parser.add_argument("--apk-dir", type=Path, default=DEFAULT_APK_DIR)
    parser.add_argument("--apk", type=Path, help="Explicit single APK/APKM/XAPK path")
    parser.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--jadx", type=Path, default=DEFAULT_JADX_EXE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument("--with-res", action="store_true", help="Also decode APK resources")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    archives = [args.apk] if args.apk else discover_archives(args.apk_dir)
    if not archives:
        print(
            f"No APK/APKM/XAPK/ZIP archives found in {args.apk_dir}. "
            "Drop com.google.android.apps.chromecast.app into apk/ and re-run."
        )
        return 0

    if not args.jadx.exists():
        print(
            f"JADX executable not found at {args.jadx}. Run 'python scripts/setup_jadx.py' first.",
            file=sys.stderr,
        )
        return 1

    jadx_ver = get_jadx_version(args.jadx)
    results: list[dict[str, Any]] = []
    for archive in archives:
        if not archive.exists():
            print(f"Archive not found: {archive}", file=sys.stderr)
            return 1
        apk_inputs = prepare_apk_inputs(archive, args.work_dir)
        out_dir, digest, cached = decompile_archive(
            archive, apk_inputs, args.work_dir, args.jadx, with_res=args.with_res
        )
        scan = scan_decompiled_tree(out_dir)
        results.append(
            {
                "archive": archive.name,
                "sha256": digest,
                "jadx_version": jadx_ver,
                "decompiled_dir": str(out_dir),
                "cached": cached,
                "apk_inputs": [p.name for p in apk_inputs],
                **scan,
            }
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"archives": results}, indent=2), encoding="utf-8")
    print(f"Wrote schema evidence to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
