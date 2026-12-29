"""APK schema snapshot diff and gRPC contract regression checker (`gwifi schema-diff`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_CONTRACT_PATH = Path(__file__).resolve().parent.parent / "schemas" / "rpc_contract.json"


def _normalize_snapshot(doc: dict[str, Any]) -> dict[str, Any]:
    """Normalize either `extract_apk_schemas.py` wrapper or a single scan dict."""
    if "archives" in doc and isinstance(doc["archives"], list) and doc["archives"]:
        target = doc["archives"][0]
    else:
        target = doc
    matches = target.get("matches") or {}
    terms: dict[str, dict[str, set[str]]] = {}
    for term, entries in matches.items():
        keys: set[str] = set()
        fields: set[str] = set()
        enums: set[str] = set()
        for entry in (entries or []):
            keys.update(str(x) for x in (entry.get("json_keys") or []))
            fields.update(str(x) for x in (entry.get("fields") or []))
            enums.update(str(x) for x in (entry.get("enums") or []))
        terms[str(term)] = {"keys": keys, "fields": fields, "enums": enums, "has_match": bool(entries)}
    return {
        "archive": str(target.get("archive") or ""),
        "sha256": str(target.get("sha256") or ""),
        "scanned_files": int(target.get("scanned_files") or 0),
        "unresolved_terms": sorted(set(str(x) for x in (target.get("unresolved_terms") or []))),
        "terms": terms,
    }


def diff_snapshots(old_doc: dict[str, Any], new_doc: dict[str, Any]) -> dict[str, Any]:
    """Compute structural differences between two APK schema extraction snapshots."""
    old_n = _normalize_snapshot(old_doc)
    new_n = _normalize_snapshot(new_doc)

    old_terms = old_n["terms"]
    new_terms = new_n["terms"]

    added_terms = sorted(t for t in new_terms if t not in old_terms and new_terms[t]["has_match"])
    removed_terms = sorted(
        t for t in old_terms
        if old_terms[t]["has_match"] and (t not in new_terms or not new_terms[t]["has_match"])
    )

    changed_terms: dict[str, dict[str, list[str]]] = {}
    for term in sorted(set(old_terms) & set(new_terms)):
        o = old_terms[term]
        n = new_terms[term]
        if not o["has_match"] or not n["has_match"]:
            continue
        delta = {
            "added_keys": sorted(n["keys"] - o["keys"]),
            "removed_keys": sorted(o["keys"] - n["keys"]),
            "added_fields": sorted(n["fields"] - o["fields"]),
            "removed_fields": sorted(o["fields"] - n["fields"]),
            "added_enums": sorted(n["enums"] - o["enums"]),
            "removed_enums": sorted(o["enums"] - n["enums"]),
        }
        if any(delta.values()):
            changed_terms[term] = delta

    breaking_count = len(removed_terms) + sum(
        1 for d in changed_terms.values() if d["removed_keys"] or d["removed_enums"]
    )
    return {
        "old_archive": old_n["archive"],
        "new_archive": new_n["archive"],
        "old_sha256": old_n["sha256"],
        "new_sha256": new_n["sha256"],
        "added_terms": added_terms,
        "removed_terms": removed_terms,
        "changed_terms": changed_terms,
        "has_breaking": breaking_count > 0,
        "breaking_count": breaking_count,
    }


def check_contract(snapshot_doc: dict[str, Any], contract: dict[str, Any]) -> dict[str, Any]:
    """Check whether required terms from `schemas/rpc_contract.json` remain present."""
    norm = _normalize_snapshot(snapshot_doc)
    required = [str(t) for t in (contract.get("required_terms") or [])]
    covered: list[str] = []
    missing: list[str] = []
    for term in required:
        info = norm["terms"].get(term)
        if info and info["has_match"]:
            covered.append(term)
        else:
            missing.append(term)
    new_surface = sorted(
        t for t, info in norm["terms"].items() if info["has_match"] and t not in set(required)
    )
    return {
        "contract_version": contract.get("contract_version", 1),
        "covered": covered,
        "breaking_missing": missing,
        "new_surface": new_surface,
        "ok": not missing,
    }


def render_diff_markdown(diff_result: dict[str, Any], contract_result: dict[str, Any] | None = None) -> str:
    """Render schema diff + contract check as concise Markdown."""
    lines = [
        "# gwifi APK Schema Diff Report",
        "",
        f"- **Old:** `{diff_result.get('old_archive') or 'old'}`",
        f"- **New:** `{diff_result.get('new_archive') or 'new'}`",
        f"- **Breaking changes:** {'YES (' + str(diff_result['breaking_count']) + ')' if diff_result['has_breaking'] else 'None'}",
        "",
    ]
    if diff_result["removed_terms"]:
        lines.append("## Removed / Unresolved Terms (BREAKING)")
        lines.extend(f"- `{t}`" for t in diff_result["removed_terms"])
        lines.append("")
    if diff_result["added_terms"]:
        lines.append("## Newly Discovered Terms")
        lines.extend(f"- `{t}`" for t in diff_result["added_terms"])
        lines.append("")
    if diff_result["changed_terms"]:
        lines.append("## Changed Terms")
        for term, delta in diff_result["changed_terms"].items():
            lines.append(f"### `{term}`")
            for k in ("removed_keys", "added_keys", "removed_enums", "added_enums", "removed_fields", "added_fields"):
                if delta[k]:
                    lines.append(f"- **{k}:** {', '.join(f'`{v}`' for v in delta[k][:20])}")
        lines.append("")
    if contract_result is not None:
        lines.append("## Contract Check")
        lines.append(f"- Covered required terms: **{len(contract_result['covered'])}**")
        lines.append(f"- Missing required terms: **{len(contract_result['breaking_missing'])}**")
        if contract_result["breaking_missing"]:
            lines.extend(f"  - MISSING: `{t}`" for t in contract_result["breaking_missing"])
    return "\n".join(lines).rstrip() + "\n"


def run_schema_diff(
    old_path: Path | str,
    new_path: Path | str,
    *,
    contract_path: Path | str | None = None,
    fmt: str = "md",
    fail_on_breaking: bool = False,
) -> tuple[str, int]:
    """Load two snapshots, compute diff (+ optional contract check), return (rendered, exit_code)."""
    old_doc = json.loads(Path(old_path).read_text(encoding="utf-8"))
    new_doc = json.loads(Path(new_path).read_text(encoding="utf-8"))
    diff = diff_snapshots(old_doc, new_doc)
    contract_res = None
    if contract_path:
        cpath = Path(contract_path)
        if cpath.exists():
            contract = json.loads(cpath.read_text(encoding="utf-8"))
            contract_res = check_contract(new_doc, contract)

    has_breaking = bool(diff["has_breaking"]) or (contract_res is not None and not contract_res["ok"])
    if fmt == "json":
        out = json.dumps({"diff": diff, "contract": contract_res}, indent=2)
    else:
        out = render_diff_markdown(diff, contract_res)

    return out, (2 if (fail_on_breaking and has_breaking) else 0)
