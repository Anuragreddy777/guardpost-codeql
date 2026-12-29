"""Evaluate the installed CodeQL bundle against fixed, inert examples only."""
from pathlib import Path
from contextlib import contextmanager
import argparse
import os
import json
import subprocess

from .checks import CASES, EXAMPLES, check_samples
from .reports import consolidate, merge_reports, run_problem


def write_json(path, value):
    pending = path.with_suffix(path.suffix + ".tmp")
    pending.write_text(json.dumps(value, indent=2), encoding="utf-8")
    pending.replace(path)


@contextmanager
def generation_lock(directory):
    """Keep concurrent refreshes from overwriting each other's coverage."""
    with (directory / ".generation.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("Another sample refresh is active") from exc
        yield


def summarize_examples(output):
    status = json.loads((output / "coverage.json").read_text(encoding="utf-8"))
    documents = []
    for family, info in status.items():
        if not isinstance(info, dict):
            continue
        doc = json.loads((output / f"{family}.sarif").read_text(encoding="utf-8"))
        problem = next(filter(None, map(run_problem, doc["runs"])), None)
        if problem:
            status[family] = "Excluded: " + problem
            continue
        report = consolidate({"sarif": doc})
        info["findings"] = report["summary"]["total"]
        info["diagnostic_warnings"] = sum(
            entry.get("level") in ("warning", "error")
            for run in doc["runs"]
            for invocation in run.get("invocations", [])
            for entry in invocation.get("toolExecutionNotifications", [])
        )
        report.update(status="completed", source="fixed sample", family=family, files=info["files"])
        write_json(output / f"{family}.json", report)
        documents.append(doc)
    write_json(output / "coverage.json", status)
    if not documents:
        return
    merged = merge_reports(documents)
    write_json(output / "codeql.sarif", merged)
    report = consolidate({"sarif": merged})
    report.update(source="fixed samples", status="partial" if len(documents) < len(status)
                  else "completed", coverage=status)
    write_json(output / "codeql.json", report)
    if all(isinstance(status.get(family), dict) for family in CASES):
        baseline = Path(__file__).resolve().parents[1] / "samples/guardpost-demo.json"
        values = json.loads(baseline.read_text(encoding="utf-8"))
        write_json(output / "guardpost-demo.json", values)
        comparison = consolidate({"sarif": merged, "guardpost": values})
        comparison.update(source="fixed samples", baseline="Synthetic GuardPost example",
                          status=report["status"], coverage=status)
        write_json(output / "comparison.json", comparison)


def main():
    output = Path("reports/examples")
    output.mkdir(parents=True, exist_ok=True)
    fixtures = {**CASES, **EXAMPLES}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="+", choices=fixtures, help="Refresh selected fixed samples")
    selection = parser.parse_args().only
    with generation_lock(output):
        generate(output, fixtures, selection)


def generate(output, fixtures, selection):
    manifest = output / "coverage.json"
    status = {"swift": "Not run on Windows", **dict.fromkeys(fixtures, "Not yet tested")}
    if selection and manifest.exists():
        previous = json.loads(manifest.read_text(encoding="utf-8"))
        for family in fixtures:
            if family not in selection and family in previous:
                status[family] = previous[family]
    write_json(output / "coverage.json", status)
    for family, files in fixtures.items():
        if selection and family not in selection:
            continue
        print("Checking", family, flush=True)
        try:
            data = check_samples(family)
            write_json(output / f"{family}.sarif", data)
            status[family] = {"files": list(files)}
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            status[family] = "Failed: " + type(exc).__name__
        write_json(output / "coverage.json", status)
        print(family, status[family], flush=True)
    summarize_examples(output)


if __name__ == "__main__":
    main()
