#!/usr/bin/env python3
"""Package validated DaC rules into a Log360 deployment/audit bundle."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
import yaml


def main() -> int:
    dist = Path("dist/log360-bundle")
    if dist.exists():
        shutil.rmtree(dist)
    (dist / "rules").mkdir(parents=True, exist_ok=True)
    (dist / "mappings").mkdir(parents=True, exist_ok=True)

    sources_file = Path("mappings/log360_sources.yml")
    if sources_file.exists():
        shutil.copy2(sources_file, dist / "mappings" / sources_file.name)

    rows: list[str] = []
    for rule_path in sorted(Path("rules/real").glob("*.yml")):
        shutil.copy2(rule_path, dist / "rules" / rule_path.name)
        rule = yaml.safe_load(rule_path.read_text(encoding="utf-8")) or {}
        mapping = rule.get("log360_mapping") or {}
        rows.append(
            f"| `{rule.get('id', '-')}` | {rule.get('title', '-')} | "
            f"{rule.get('severity', '-')} | {rule.get('status', '-')} | "
            f"`{rule.get('source', '-')}` | {mapping.get('alert_profile', '-')} |"
        )

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    manifest = "\n".join(
        [
            "# Log360 DaC Deployment Bundle",
            "",
            f"Generated: {timestamp}",
            "",
            "| Rule ID | Title | Severity | Status | Source | Log360 Alert Profile |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
            *rows,
            "",
        ]
    )
    (dist / "MANIFEST.md").write_text(manifest, encoding="utf-8")
    print(f"Built bundle at {dist} with {len(rows)} rule(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
