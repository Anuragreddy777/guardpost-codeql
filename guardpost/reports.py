from collections import Counter
from math import isfinite

LEVELS = ["unknown", "low", "medium", "high", "critical"]


def severity(result, rule):
    score = rule.get("properties", {}).get("security-severity")
    if score is not None:
        number = float(score)
        if not isfinite(number) or not 0 <= number <= 10:
            raise ValueError
        return LEVELS[sum(number >= threshold for threshold in (0.1, 4, 7, 9))]
    level = result.get("level", rule.get("defaultConfiguration", {}).get("level"))
    return {"error": "high", "warning": "medium", "note": "low"}.get(level, "unknown")


def items(value):
    if not isinstance(value, list):
        raise ValueError
    return value


def parse(sarif):
    if sarif["version"] != "2.1.0" or not items(sarif["runs"]):
        raise ValueError
    for run in sarif["runs"]:
        driver = run["tool"]["driver"]
        if driver["name"].lower() != "codeql":
            raise ValueError
        rules = {r["id"]: r for r in items(driver.get("rules", []))}
        for result in items(run["results"]):
            key = result["ruleId"]
            rule = rules.get(key, {})
            locations = items(result.get("locations", []))
            physical = locations[0].get("physicalLocation", {}) if locations else {}
            yield dict(rule=key, file=physical.get("artifactLocation", {}).get("uri"),
                       line=physical.get("region", {}).get("startLine"),
                       message=result["message"]["text"], severity=severity(result, rule),
                       recommendation=rule.get("help", {}).get("text"),
                       documentation=rule.get("helpUri"),
                       tags=rule.get("properties", {}).get("tags", []))


def consolidate(data):
    findings = {}
    sources = [("codeql", parse(data["sarif"]))]
    if "guardpost" in data:
        sources.append(("guardpost", items(data["guardpost"])))
    for source, rows in sources:
        for row in rows:
            rule, path, line = row["rule"], row["file"], row["line"]
            if not isinstance(rule, str) or not rule.strip() or row["severity"] not in LEVELS:
                raise ValueError
            if path is not None:
                path = path.replace(chr(92), "/").removeprefix("./")
            if line is not None and (type(line) is not int or line < 1):
                raise ValueError
            if not isinstance(row["message"], str):
                raise ValueError
            key = (rule, path, line) if path and line else len(findings)
            entry = findings.setdefault(key, dict(rule=rule, file=path, line=line,
                                                  severity="unknown", evidence={}))
            entry["severity"] = max(entry["severity"], row["severity"], key=LEVELS.index)
            entry["evidence"].setdefault(source, []).append(row)
    counts = Counter()
    for entry in findings.values():
        evidence = entry["evidence"]
        counts["both" if len(evidence) == 2 else next(iter(evidence)) + "_only"] += 1
    return dict(status="imported", findings=list(findings.values()),
                summary=dict(total=len(findings), severity=Counter(
                    entry["severity"] for entry in findings.values())),
                comparison={k: counts[k] for k in ("both", "codeql_only", "guardpost_only")}
                if "guardpost" in data else None)
