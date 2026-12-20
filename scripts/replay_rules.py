import argparse
import json
import sys
from pathlib import Path
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_logs import normalize_record


def load_jsonl(path: Path) -> list[dict]:
    records = []
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            records.append(normalize_record(raw))
    return records


def matches_detection(record: dict, detection: dict) -> bool:
    for key, expected in detection.items():
        if key == "threshold_count":
            continue
        if record.get(key) != expected:
            return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay fixtures against a YAML rule.")
    parser.add_argument("--rule", required=True, type=Path)
    parser.add_argument("--tp", required=True, type=Path)
    parser.add_argument("--tn", required=True, type=Path)
    args = parser.parse_args()

    rule = yaml.safe_load(args.rule.read_text(encoding="utf-8"))
    detection = rule.get("detection") or {}
    if not detection:
        print(f"ERROR: No detection block in {args.rule}", file=sys.stderr)
        return 1

    tp_records = load_jsonl(args.tp)
    tn_records = load_jsonl(args.tn)

    tp_hits = [r for r in tp_records if matches_detection(r, detection)]
    tn_hits = [r for r in tn_records if matches_detection(r, detection)]

    print(f"Rule: {rule.get('id', args.rule)} | TP hits: {len(tp_hits)}/{len(tp_records)} | TN hits: {len(tn_hits)}/{len(tn_records)}")

    failed = False
    if not tp_hits:
        print("FAIL: Expected at least 1 true-positive match.", file=sys.stderr)
        failed = True
    if tn_hits:
        print("FAIL: Expected 0 true-negative matches.", file=sys.stderr)
        failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
