#!/usr/bin/env python3
"""Compare two GitHub Trust Auditor JSON reports without changing either report."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def _load_report(path: str) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read valid JSON report: {path}") from exc
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError(f"unsupported report schema: {path}")
    if not isinstance(data.get("username"), str) or not data["username"].strip():
        raise ValueError(f"report has no valid username: {path}")
    if not isinstance(data.get("score"), dict):
        raise ValueError(f"report has no score object: {path}")
    total = data["score"].get("total")
    if isinstance(total, bool) or not isinstance(total, int):
        raise ValueError(f"report score.total must be an integer: {path}")
    if not isinstance(data.get("repositories"), list):
        raise ValueError(f"report repositories must be a list: {path}")
    return data


def _finding_counts(report: dict[str, Any]) -> Counter[tuple[str, str, str, str]]:
    counts: Counter[tuple[str, str, str, str]] = Counter()
    for repo in report["repositories"]:
        if not isinstance(repo, dict) or not isinstance(repo.get("full_name"), str):
            raise ValueError("report contains an invalid repository entry")
        findings = repo.get("findings", [])
        if not isinstance(findings, list):
            raise ValueError(f"findings must be a list for {repo['full_name']}")
        for finding in findings:
            if not isinstance(finding, dict):
                raise ValueError(f"invalid finding in {repo['full_name']}")
            fields = (finding.get("rule_id"), finding.get("path"), finding.get("summary"))
            if any(not isinstance(value, str) or not value for value in fields):
                raise ValueError(f"finding is missing rule_id, path, or summary in {repo['full_name']}")
            counts[(repo["full_name"], fields[1], fields[0], fields[2])] += 1
    return counts


def _format_changes(before: Counter, after: Counter, delta: int) -> list[dict[str, Any]]:
    changes = []
    for key in sorted(set(before) | set(after)):
        amount = after[key] - before[key]
        if (delta > 0 and amount > 0) or (delta < 0 and amount < 0):
            changes.append({
                "repository": key[0],
                "path": key[1],
                "rule_id": key[2],
                "summary": key[3],
                "count": abs(amount),
            })
    return changes


def compare_reports(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    if baseline["username"].casefold() != current["username"].casefold():
        raise ValueError("reports must belong to the same account or repository target")
    if baseline.get("scan_mode", "account") != current.get("scan_mode", "account"):
        raise ValueError("reports must use the same scan mode")

    before = _finding_counts(baseline)
    after = _finding_counts(current)
    score_before = baseline["score"]["total"]
    score_after = current["score"]["total"]
    return {
        "schema_version": 1,
        "username": current["username"],
        "scan_mode": current.get("scan_mode", "account"),
        "score": {
            "baseline": score_before,
            "current": score_after,
            "delta": score_after - score_before,
        },
        "findings": {
            "baseline": sum(before.values()),
            "current": sum(after.values()),
            "new": _format_changes(before, after, 1),
            "resolved": _format_changes(before, after, -1),
        },
        "coverage": {
            "baseline": baseline.get("coverage", {}),
            "current": current.get("coverage", {}),
        },
        "note": "Finding identity uses repository, path, rule ID, and summary; line-number-only changes do not create new findings.",
    }


def _markdown_cell(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "\\`")


def render_markdown(result: dict[str, Any]) -> str:
    """Render a copy-ready Markdown comparison."""
    score = result["score"]
    findings = result["findings"]
    lines = [
        f"# Audit comparison: {_markdown_cell(result['username'])}",
        "",
        f"- **Scan mode:** {_markdown_cell(result['scan_mode'])}",
        f"- **Score:** {score['baseline']} → {score['current']} ({score['delta']:+d})",
        f"- **Findings:** {findings['baseline']} → {findings['current']}",
        "",
    ]
    for label, heading in (("new", "New findings"), ("resolved", "Resolved findings")):
        lines.extend([f"## {heading}", ""])
        items = findings[label]
        if not items:
            lines.extend(["None.", ""])
            continue
        lines.extend([
            "| Repository | Path | Rule | Summary | Count |",
            "|---|---|---|---|---:|",
        ])
        for item in items:
            cells = [_markdown_cell(item[key]) for key in ("repository", "path", "rule_id", "summary")]
            lines.append("| " + " | ".join(cells) + f" | {item['count']} |")
        lines.append("")
    lines.extend([
        f"> {_markdown_cell(result['note'])}",
        "",
        "_Generated locally by GitHub Trust Auditor. Review findings before treating this comparison as a security verdict._",
    ])
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compare two GitHub Trust Auditor JSON reports.")
    parser.add_argument("baseline", help="Earlier JSON report")
    parser.add_argument("current", help="Newer JSON report")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")\n    parser.add_argument("--markdown", action="store_true", help="Print a copy-ready Markdown report")
    parser.add_argument("--markdown", action="store_true", help="Print a copy-ready Markdown report")
    parser.add_argument("--output", help="Optional path to write the comparison JSON")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        result = compare_reports(_load_report(args.baseline), _load_report(args.current))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"comparison failed: {exc}") from exc

    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    markdown = render_markdown(result)
    if args.json and args.markdown:
        raise SystemExit("choose only one of --json or --markdown")
    if args.output:
        Path(args.output).write_text(markdown if args.markdown else rendered + "\n", encoding="utf-8")
    if args.json:
        print(rendered)
    elif args.markdown:
        print(markdown, end="")
    else:
        score = result["score"]
        findings = result["findings"]
        print(f"GitHub Trust Auditor comparison — {result['username']}")
        print(f"Score: {score['baseline']} -> {score['current']} ({score['delta']:+d})")
        print(f"Findings: {findings['baseline']} -> {findings['current']}")
        print(f"New: {len(findings['new'])} finding groups; resolved: {len(findings['resolved'])} finding groups")
        for label in ("new", "resolved"):
            for item in findings[label]:
                print(f"  {label.upper()}: {item['repository']} {item['path']} [{item['rule_id']}] x{item['count']}")
        if args.output:
            print(f"Comparison written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
