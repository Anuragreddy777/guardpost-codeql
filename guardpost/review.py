"""Combine existing CodeQL reports for one repository without running its code."""
import argparse
import json
import subprocess
from pathlib import Path

from .github import clone_inventory
from .inventory import inventory
from .reports import consolidate, merge_reports


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def prepare_review(repository, reports, baseline=None):
    sarif = merge_reports(reports)
    data = {"sarif": sarif}
    if baseline is not None:
        data["guardpost"] = baseline
    report = consolidate(data)
    if repository.startswith("https://"):
        project = clone_inventory(repository)
        origin = report["provenance"]
        if origin.get("revisionId", project["commit"]) != project["commit"]:
            raise ValueError("Report revision differs from the repository default branch")
        expected = "https://github.com/" + project["repository"]
        uri = origin.get("repositoryUri", expected).rstrip("/").removesuffix(".git")
        if uri.casefold() != expected.casefold():
            raise ValueError("Report repository does not match the GitHub URL")
    else:
        root = Path(repository).resolve(strict=True)
        project = inventory(root)
        project["repository"] = root.name
        project["unreadable"] = len(project["unreadable"])
    report["repository"] = project.pop("repository")
    report["inventory"] = project
    report["source"] = "existing reports"
    return sarif, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="Local folder or HTTPS GitHub repository URL")
    parser.add_argument("reports", type=Path, nargs="+", help="CodeQL SARIF files for one revision")
    parser.add_argument("--guardpost", type=Path, help="GuardPost SARIF or JSON finding list")
    parser.add_argument("--output", type=Path, default=Path("reports/review"))
    args = parser.parse_args()
    try:
        inputs = [read_json(path) for path in args.reports]
        baseline = read_json(args.guardpost) if args.guardpost else None
        if args.guardpost and baseline is None:
            raise ValueError("GuardPost input must be a SARIF document or a list")
        sarif, report = prepare_review(args.repository, inputs, baseline)
        args.output.mkdir(parents=True, exist_ok=True)
        outputs = {args.output / "codeql.sarif": sarif, args.output / "assessment.json": report}
        sources = {path.resolve() for path in args.reports}
        if args.guardpost:
            sources.add(args.guardpost.resolve())
        if any(path.resolve() in sources for path in outputs):
            raise ValueError("Output would overwrite an input file")
        for dest, value in outputs.items():
            dest.write_text(json.dumps(value, indent=2, allow_nan=False), encoding="utf-8")
        print(report["repository"], report["summary"], report["comparison"])
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
