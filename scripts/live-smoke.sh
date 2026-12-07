#!/bin/sh
set -eu
cache=${1:?Provide an absolute path to a preloaded Trivy cache}
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
mkdir "$temp/target"
python3 - "$temp/target" <<'PY'
import json
import sys
from pathlib import Path

target = Path(sys.argv[1])
(target / "example.py").write_text("import requests\nrequests.get(url, verify=False)\n")
marker = "gh" + "p_" + "aB9cD8eF7gH6iJ5kL4mN3oP2qR1sT0uV9wX8"
(target / "example.env").write_text(f'TEST_TOKEN="{marker}"\n')
(target / "package-lock.json").write_text(json.dumps({
    "name": "shadeguard-smoke",
    "version": "1.0.0",
    "lockfileVersion": 2,
    "requires": True,
    "packages": {
        "": {"name": "shadeguard-smoke", "version": "1.0.0", "dependencies": {"lodash": "4.17.11"}},
        "node_modules/lodash": {"version": "4.17.11"},
    },
    "dependencies": {"lodash": {"version": "4.17.11"}},
}))
PY
shadeguard scan "$temp/target" --authorized --trivy-cache "$cache" > "$temp/report.json"
python3 - "$temp/report.json" "$temp/target/example.env" <<'PY'
import json
import sys
from pathlib import Path

report_text = Path(sys.argv[1]).read_text()
marker = Path(sys.argv[2]).read_text().split('"')[1]
report = json.loads(report_text)
categories = {finding["category"] for finding in report["findings"]}
if report["status"] != "completed" or categories != {"sast", "secret", "dependency"}:
    sys.exit("Live smoke did not produce all three expected categories.")
if marker in report_text:
    sys.exit("Redaction failed.")
print("Live smoke passed for all three scanners.")
PY
