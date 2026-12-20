#!/usr/bin/env python3
"""Replay fixture JSONL records against YAML detection rules."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_logs import normalize_record


def load_jsonl(path: Path) -> list[dict]:
    records: list[dict] = []
    with path.open("r", encoding="utf-8") as f:
        for _line_no, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            raw = json.loads(stripped)
            records.append(normalize_record(raw))
    return records


def matches_detection(record: dict, detection: dict) -> bool:
    for key, expected in detection.items():
        if key == "threshold_count":
            continue
        if record.get(key) != expected:
            return False
    return True


def replay_single_rule(rule_path: Path, tp_path: Path, tn_path: Path) -> int:
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8")) or {}
    detection = rule.get("detection") or {}
    if not detection:
        print(f"ERROR: No detection block in {rule_path}", file=sys.stderr)
        return 1

    tp_records = load_jsonl(tp_path)
    tn_records = load_jsonl(tn_path)

    tp_hits = [r for r in tp_records if matches_detection(r, detection)]
    tn_hits = [r for r in tn_records if matches_detection(r, detection)]

    print(
        f"Rule: {rule.get('id', rule_path)} | "
        f"TP hits: {len(tp_hits)}/{len(tp_records)} | "
        f"TN hits: {len(tn_hits)}/{len(tn_records)}"
    )

    failed = False
    if not tp_hits:
        print("FAIL: Expected at least 1 true-positive match.", file=sys.stderr)
        failed = True
    if tn_hits:
        print("FAIL: Expected 0 true-negative matches.", file=sys.stderr)
        failed = True

    return 1 if failed else 0


def replay_directory(rules_dir: Path, fixtures_dir: Path, strict: bool) -> int:
    if not rules_dir.is_dir():
        print(f"ERROR: Rules directory not found: {rules_dir}", file=sys.stderr)
        return 1

    rule_files = sorted(
        p for p in rules_dir.iterdir()
        if p.is_file() and p.suffix in (".yml", ".yaml")
    )
    if not rule_files:
        print(f"ERROR: No rule files found in {rules_dir}", file=sys.stderr)
        return 1

    enforce_fixtures = strict or rules_dir.resolve().name == "real"
    failures = 0

    for rule_path in rule_files:
        fixture_dir = fixtures_dir / rule_path.stem
        tp_path = fixture_dir / "tp.jsonl"
        tn_path = fixture_dir / "tn.jsonl"

        missing: list[str] = []
        for fixture_path in (tp_path, tn_path):
            if not fixture_path.is_file() or fixture_path.stat().st_size == 0:
                missing.append(str(fixture_path))

        if missing:
            msg = f"Missing or empty fixtures for {rule_path}: {', '.join(missing)}"
            if enforce_fixtures:
                print(f"FAIL: {msg}", file=sys.stderr)
                failures += 1
            else:
                print(f"WARN: {msg} (skipping)")
            continue

        if replay_single_rule(rule_path, tp_path, tn_path) != 0:
            failures += 1

    if failures:
        print(f"Replay failed for {failures} rule(s).", file=sys.stderr)
        return 1

    print(f"Replay passed for {len(rule_files)} rule(s).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay fixtures against YAML rule(s).")
    parser.add_argument("--rule", type=Path)
    parser.add_argument("--tp", type=Path)
    parser.add_argument("--tn", type=Path)
    parser.add_argument("--rules-dir", type=Path)
    parser.add_argument("--fixtures-dir", type=Path, default=Path("tests/fixtures"))
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()

    if args.rules_dir is not None:
        return replay_directory(args.rules_dir, args.fixtures_dir, args.strict)

    if not (args.rule and args.tp and args.tn):
        parser.error("Provide either --rules-dir (with --fixtures-dir) or all of --rule, --tp, and --tn.")

    return replay_single_rule(args.rule, args.tp, args.tn)


if __name__ == "__main__":
    raise SystemExit(main())
