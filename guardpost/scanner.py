"""Local, build-free CodeQL analysis for a trusted working tree."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from .inventory import SKIP, LANG

BUNDLE = Path(os.environ.get("LOCALAPPDATA", ".")) / "GuardPost/v2.27.7/codeql"
CLI = BUNDLE / "codeql.exe"


def snapshot(root, target, counts=None):
    count = size = 0
    for folder, dirs, files in os.walk(root, onerror=raise_error):
        base = Path(folder)
        dirs[:] = [d for d in dirs if d not in SKIP and not (base/d).is_symlink()
                   and not (base/d).is_junction()]
        for name in files:
            source = base / name
            language = LANG.get(source.suffix.lower())
            if language not in ("Python", "JavaScript", "TypeScript") or source.is_symlink():
                continue
            if counts is not None:
                counts[language] = counts.get(language, 0) + 1
            size += source.stat().st_size
            count += 1
            if count > 5000 or size > 50 * 1024**2:
                raise ValueError("Project exceeds the local scan limit.")
            dest = target / source.relative_to(root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
    if not count:
        raise ValueError("No Python, JavaScript or TypeScript files found.")
    return count


def raise_error(error):
    raise error


def analyze(root):
    root = Path(root).resolve(strict=True)
    if not CLI.is_file():
        raise FileNotFoundError("CodeQL bundle unavailable")
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([sys.base_prefix, env["PATH"]])
    with TemporaryDirectory(prefix="gp-") as tmp:
        work = Path(tmp)
        source = work / "source"
        counts = {}
        snapshot(root, source, counts)
        result = {"version": "2.1.0", "runs": []}
        families = []
        if "Python" in counts:
            families.append("python")
        if counts.keys() & {"JavaScript", "TypeScript"}:
            families.append("javascript")
        for family in families:
            db = work / family
            output = work / f"{family}.sarif"
            for command in [
                ["create", db, f"--language={family}", "--build-mode=none", f"--source-root={source}"],
                ["analyze", db, f"codeql/{family}-queries:codeql-suites/{family}-code-quality.qls",
                 "--format=sarifv2.1.0", f"--output={output}", "--ram=2048"],
            ]:
                subprocess.run([CLI, "database", *command, "--threads=2"], cwd=work, env=env,
                               stdin=subprocess.DEVNULL, check=True, timeout=600)
            runs = json.loads(output.read_text(encoding="utf-8"))["runs"]
            if not runs or any(i.get("executionSuccessful") is False for r in runs
                               for i in r.get("invocations", [])):
                raise RuntimeError("Incomplete analysis")
            result["runs"].extend(runs)
        return result, counts
