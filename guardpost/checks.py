"""Run the bundled security suites on fixed, inert regression fixtures only."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from .scanner import CLI

CASES = {
    "python": {"example.py": """import requests

def sample():
    return requests.get("https://example.invalid", verify=False)
"""},
    "javascript": {
        "example.js": """const https = require('https');
https.get('https://example.invalid', {rejectUnauthorized: false});
""",
        "label.ts": "export const label: string = 'fixture';",
    },
}


def check_samples():
    combined = {"version": "2.1.0", "runs": []}
    env = dict(os.environ, PATH=sys.base_prefix + os.pathsep + os.environ["PATH"])
    for language, files in CASES.items():
        with TemporaryDirectory(prefix="gp-test-") as folder:
            temp = Path(folder)
            source = temp / "sample"
            source.mkdir()
            for name, text in files.items():
                (source / name).write_text(text, encoding="utf-8")
            db = temp / "db"
            report = temp / "results.sarif"
            for command in [
                ["create", db, f"--language={language}", "--build-mode=none", f"--source-root={source}"],
                ["analyze", db, f"codeql/{language}-queries:codeql-suites/{language}-security-extended.qls",
                 "--format=sarifv2.1.0", f"--output={report}", "--ram=2048"],
            ]:
                subprocess.run([CLI, "database", *command, "--threads=2"], cwd=temp,
                               env=env, check=True, timeout=600, stdin=subprocess.DEVNULL)
            runs = json.loads(report.read_text(encoding="utf-8"))["runs"]
            if not runs or any(not i.get("executionSuccessful", True)
                               for r in runs for i in r.get("invocations", [])):
                raise RuntimeError("Incomplete sample analysis")
            combined["runs"].extend(runs)
    return combined
