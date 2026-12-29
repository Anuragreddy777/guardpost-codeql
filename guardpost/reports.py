"""Normalize CodeQL SARIF and compare findings for one repository revision."""
from collections import Counter
from math import isfinite
from pathlib import PurePosixPath
from urllib.parse import unquote

from .inventory import LANG

LEVELS = ["unknown", "low", "medium", "high", "critical"]
GUIDANCE = {
    "py/request-without-cert-validation": "Keep certificate validation enabled. Supply a trusted CA bundle when needed.",
    "js/disabling-certificate-validation": "Enable TLS certificate validation and configure a trusted CA for private certificates.",
    "py/unused-import": "Remove the import if it is unnecessary and has no required side effects.",
}


def severity(result, rule):
    score = rule.get("properties", {}).get("security-severity")
    if score is not None:
        number = float(score)
        if not isfinite(number) or not 0 <= number <= 10:
            raise ValueError
        if number == 0:
            return "unknown"
        return LEVELS[1 + sum(number >= threshold for threshold in (4, 7, 9))]
    level = result.get("level", rule.get("defaultConfiguration", {}).get("level"))
    return {"error": "high", "warning": "medium", "note": "low"}.get(level, "unknown")


def items(value):
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    return value


def merge_reports(documents):
    runs = []
    for document in items(documents):
        if document["version"] != "2.1.0" or not items(document["runs"]):
            raise ValueError("Expected SARIF 2.1.0 with at least one run")
        runs.extend(document["runs"])
    if not runs:
        raise ValueError("No reports supplied")
    if len(documents) == 1:
        return documents[0]
    if any(doc.get("inlineExternalProperties") for doc in documents):
        raise ValueError("Use self-contained SARIF files")
    return {"version": "2.1.0", "runs": runs}


def revisions(runs):
    identities = {}
    for run in runs:
        for origin in items(run.get("versionControlProvenance", [])):
            for key in ("repositoryUri", "revisionId"):
                value = origin.get(key)
                if value and identities.setdefault(key, value) != value:
                    raise ValueError("Mismatched report revisions")
    return identities


def run_problem(run):
    for invocation in items(run.get("invocations", [])):
        if invocation.get("executionSuccessful") is False:
            return "Failed invocation"
        for note in items(invocation.get("toolExecutionNotifications", [])):
            if note.get("level") == "error":
                return "Analysis reported an error"
            if note.get("level") == "warning" and note.get("message", {}).get("text", "").startswith("Compiler error"):
                return "Compiler diagnostic; coverage unverified"
    for metric in items(run.get("properties", {}).get("metricResults", [])):
        if metric.get("ruleId", "").endswith("/number-of-files-extracted-with-errors") and metric["value"] > 0:
            return "Source extraction error"
    return None


def parse(sarif, baseline=False):
    if sarif["version"] != "2.1.0" or not items(sarif["runs"]):
        raise ValueError
    for number, run in enumerate(sarif["runs"], 1):
        driver = run["tool"]["driver"]
        if not baseline and driver["name"].lower() != "codeql":
            raise ValueError
        problem = run_problem(run)
        if problem:
            raise ValueError(problem)
        rules = {r["id"]: r for r in items(driver.get("rules", []))}
        artifacts = items(run.get("artifacts", []))
        for result in items(run["results"]):
            key = result["ruleId"]
            rule = rules.get(key, {})
            locations = items(result.get("locations", []))
            physical = locations[0].get("physicalLocation", {}) if locations else {}
            artifact = physical.get("artifactLocation", {})
            if not artifact.get("uri") and "index" in artifact:
                index = artifact["index"]
                if type(index) is not int or not 0 <= index < len(artifacts):
                    raise ValueError
                artifact = artifacts[index]["location"]
            path = artifact.get("uri")
            tags = items(rule.get("properties", {}).get("tags", []))
            help_text = rule.get("help", {})
            yield dict(rule=key, file=unquote(path) if path else None,
                       line=physical.get("region", {}).get("startLine"),
                       message=result["message"]["text"], severity=severity(result, rule),
                       recommendation=help_text.get("text") or help_text.get("markdown") or GUIDANCE.get(key),
                       documentation=rule.get("helpUri"), tags=tags, run=number,
                       code_flows=len(items(result.get("codeFlows", []))))


def consolidate(data):
    sarif = data["sarif"]
    runs = list(items(sarif["runs"]))
    findings = {}
    sources = [("codeql", parse(sarif))]
    if "guardpost" in data:
        baseline = data["guardpost"]
        if isinstance(baseline, dict):
            runs.extend(items(baseline["runs"]))
            baseline = parse(baseline, baseline=True)
        else:
            baseline = items(baseline)
        sources.append(("guardpost", baseline))
    provenance = revisions(runs)
    for source, rows in sources:
        for row in rows:
            rule, path, line = row["rule"], row["file"], row["line"]
            if not isinstance(rule, str) or not rule.strip() or row["severity"] not in LEVELS:
                raise ValueError
            if path is not None:
                if not isinstance(path, str):
                    raise ValueError
                path = path.replace(chr(92), "/").removeprefix("./")
            if line is not None and (type(line) is not int or line < 1):
                raise ValueError
            if not isinstance(row["message"], str):
                raise ValueError
            advice = row.get("recommendation")
            if advice is not None and not isinstance(advice, str):
                raise ValueError
            key = (rule, path, line) if path and line else len(findings)
            entry = findings.setdefault(key, dict(
                rule=rule, file=path, line=line, severity="unknown", evidence={},
                language=LANG.get(PurePosixPath(path or "").suffix.lower(), "Unknown"),
                recommendation=None, cwe=[]))
            entry["severity"] = max(entry["severity"], row["severity"], key=LEVELS.index)
            entry["recommendation"] = entry["recommendation"] or advice
            for tag in items(row.get("tags", [])):
                value = tag.split("/")[-1].upper()
                if value.startswith("CWE-") and value[4:].isdigit() and value not in entry["cwe"]:
                    entry["cwe"].append(value)
            entry["evidence"].setdefault(source, []).append(row)
    counts = Counter()
    for entry in findings.values():
        evidence = entry["evidence"]
        counts["both" if len(evidence) == 2 else next(iter(evidence)) + "_only"] += 1
    return dict(status="imported", findings=list(findings.values()),
                codeql_runs=len(sarif["runs"]), provenance=provenance,
                findings_by_language=Counter(f["language"] for f in findings.values()),
                summary=dict(total=len(findings), severity=Counter(
                    entry["severity"] for entry in findings.values())),
                comparison={k: counts[k] for k in ("both", "codeql_only", "guardpost_only")}
                if "guardpost" in data else None)
