import sys
import yaml

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def load_rules(path: str) -> dict[str, dict]:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return data if isinstance(data, dict) else {}


def diff_rules(before: dict[str, dict], after: dict[str, dict]) -> tuple[list[str], list[str]]:
    blockers, warnings = [], []

    for rule_id in sorted(set(before) & set(after)):
        old, new = before[rule_id], after[rule_id]
        old_enabled = (old.get("tuning") or {}).get("enabled", True)
        new_enabled = (new.get("tuning") or {}).get("enabled", True)

        if old_enabled and not new_enabled:
            blockers.append(f"{rule_id}: disabled in PR")
        if old.get("query") != new.get("query") and old.get("version") == new.get("version"):
            blockers.append(f"{rule_id}: query modified without version bump")

        old_sev = SEVERITY_RANK.get(str(old.get("severity", "")).lower(), 0)
        new_sev = SEVERITY_RANK.get(str(new.get("severity", "")).lower(), 0)
        if new_sev < old_sev:
            warnings.append(f"{rule_id}: severity lowered ({old.get('severity')} -> {new.get('severity')})")

    for rule_id in sorted(set(before) - set(after)):
        warnings.append(f"{rule_id}: removed; check alerts and dashboards")

    return blockers, warnings


if __name__ == "__main__":
    blockers, warnings = diff_rules(load_rules(sys.argv[1]), load_rules(sys.argv[2]))
    for w in warnings:
        print(f"WARN: {w}")
    for b in blockers:
        print(f"BLOCK: {b}")
    sys.exit(1 if blockers else 0)
