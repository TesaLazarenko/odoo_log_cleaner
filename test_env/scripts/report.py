"""Check which planted secrets reached the logs of one version and write secrets.json."""

import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import quote

LOGS = Path("/logs")
# pprint splits long strings into adjacent literals on separate lines
WRAPPED = re.compile(r"(['\"])\s*\n\s*b?\1")
RECORD = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \d+ [A-Z]+ \S+ \S+: ", re.M)


def main():
    scenario = json.loads((LOGS / "scenario.json").read_text())
    kinds = {item["value"]: item["kind"] for item in scenario["secrets"]}
    found_in = {value: [] for value in kinds}
    for path in sorted(LOGS.glob("odoo-*.log")):
        text = path.read_text(errors="replace")
        joined = WRAPPED.sub("", text)
        for value, files in found_in.items():
            if value in joined or quote(value, safe="") in joined:
                files.append(path.name)
        is_json = path.name == "odoo-json.log"
        records = text.count("\n") if is_json else len(RECORD.findall(text))
        counts = Counter(kinds[value] for value, files in found_in.items() if path.name in files)
        tracebacks = text.count("Traceback (most recent call last)")
        print(f"{path.name}: {path.stat().st_size // 1024} KiB, {records} records, {tracebacks} tracebacks")
        print(f"  secrets: {dict(sorted(counts.items()))}")
    result = [{"kind": kinds[value], "value": value, "files": files} for value, files in found_in.items() if files]
    (LOGS / "secrets.json").write_text(json.dumps(result, indent=1, ensure_ascii=False))
    print(f"never logged kinds: {sorted(set(kinds.values()) - {item['kind'] for item in result}) or 'none'}")


main()
