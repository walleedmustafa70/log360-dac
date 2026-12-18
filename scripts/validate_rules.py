from pathlib import Path
import re
import sys
import yaml

MITRE_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_STATUSES = {"test", "staging", "prod"}
REQUIRED_FIELDS = ("id", "title", "severity", "status", "query")

def validate_file(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{path}: invalid YAML -> {exc}"]
    if not isinstance(data, dict):
        return [f"{path}: root must be a mapping"]
    for field in REQUIRED_FIELDS:
        if not data.get(field):
            errors.append(f"{path}: missing '{field}'")
    if str(data.get("severity", "")).lower() not in VALID_SEVERITIES:
        errors.append(f"{path}: invalid severity")
    if str(data.get("status", "")).lower() not in VALID_STATUSES:
        errors.append(f"{path}: invalid status")
    techniques = data.get("mitre_attacks") or []
    if not isinstance(techniques, list) or not techniques:
        errors.append(f"{path}: missing mitre_attacks")
    elif any(not MITRE_PATTERN.match(str(t)) for t in techniques):
        errors.append(f"{path}: bad MITRE ID")
    if data.get("status") == "prod" and not data.get("owner"):
        errors.append(f"{path}: prod rule missing owner")
    tuning = data.get("tuning") or {}
    if isinstance(tuning, dict) and tuning.get("enabled") is False and not tuning.get("expires_at"):
        errors.append(f"{path}: disabled rule missing expires_at")
    return errors
def main() -> int:
    rules_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "rules")
    files = sorted(list(rules_dir.glob("*.yml")) + list(rules_dir.glob("*.yaml")))
    if not files:
        print(f"No rules in {rules_dir}")
        return 1
    errors, seen_ids = [], {}
    for path in files:
        errors.extend(validate_file(path))
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            rule_id = data.get("id")
            if rule_id in seen_ids:
                errors.append(f"Duplicate id '{rule_id}' in {path} and {seen_ids[rule_id]}")
            elif rule_id:
                seen_ids[rule_id] = path
        except Exception:
            pass
    if errors:
        print("FAILED:\n" + "\n".join(f" - {e}" for e in errors))
        return 1
    print(f"OK: {len(files)} rule file(s) passed.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
