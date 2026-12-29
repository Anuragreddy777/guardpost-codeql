from copy import deepcopy
import json
from pathlib import Path

import pytest
from app import create_app


@pytest.fixture
def client(tmp_path):
    return create_app(tmp_path / "results.db", tmp_path).test_client()


@pytest.fixture
def document():
    return json.loads(Path("samples/request.json").read_text())["sarif"]


def test_all_requested_languages(client, tmp_path):
    for ext in "java js ts py cpp cs go rb kt swift rs".split():
        (tmp_path / f"demo.{ext}").touch()
    result = client.get("/api/inventory").json
    assert result["total_files"] == 11
    assert set(result["languages"]) == {
        "Java", "JavaScript", "TypeScript", "Python", "C/C++", "C#",
        "Go", "Ruby", "Kotlin", "Swift", "Rust",
    }
    assert not result["unreadable"]


def test_consolidated_export(client, document):
    run = document["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    rule["properties"]["tags"] = ["external/cwe/cwe-295"]
    rule["help"] = {"text": "Check certificate validation."}
    run["results"][0]["codeFlows"] = [{"threadFlows": []}]
    other = deepcopy(document)
    other_run = other["runs"][0]
    other_run["artifacts"] = [{"location": {"uri": "src/demo%20file.ts"}}]
    other_run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
    baseline = deepcopy(document)
    baseline["runs"][0]["tool"]["driver"]["name"] = "GuardPost"
    response = client.post("/api/scans", json={
        "reports": [document, other], "guardpost": baseline,
    })
    assert response.status_code == 201
    data = response.json
    assert data["comparison"] == {"both": 1, "codeql_only": 1, "guardpost_only": 0}
    assert data["findings_by_language"] == {"Python": 1, "TypeScript": 1}
    assert data["findings"][0]["recommendation"] == "Check certificate validation."
    assert data["findings"][0]["cwe"] == ["CWE-295"]
    assert data["findings"][0]["evidence"]["codeql"][0]["code_flows"] == 1
    assert data["findings"][1]["file"] == "src/demo file.ts"
    url = "/api/scans/" + data["scan_id"] + "/report/"
    assert client.get(url + "json").json == data
    assert client.get(url + "sarif").json["runs"] == [run, other_run]


@pytest.mark.parametrize("key", ["revisionId", "repositoryUri"])
def test_reject_conflicts(client, document, key):
    other = deepcopy(document)
    document["runs"][0]["versionControlProvenance"] = [{key: "one"}]
    other["runs"][0]["versionControlProvenance"] = [{key: "two"}]
    for request in ({"reports": [document, other]}, {"sarif": document, "guardpost": other}):
        assert client.post("/api/scans", json=request).status_code == 400
    assert client.get("/api/scans").json == []


def test_failed_analysis_is_not_a_clean_report(client, document):
    document["runs"][0].update(results=[], invocations=[{"executionSuccessful": False}])
    assert client.post("/api/scans", json={"reports": [document]}).status_code == 400
    assert client.get("/api/scans").json == []


def test_duplicate_evidence_and_no_help(client, document):
    data = client.post("/api/scans", json={"reports": [document, document]}).json
    assert data["summary"]["total"] == 1
    assert len(data["findings"][0]["evidence"]["codeql"]) == 2
    assert data["findings"][0]["recommendation"] is None
    assert data["comparison"] is None


def test_review_inventory_is_separate_from_findings(tmp_path, document):
    from guardpost.review import prepare_review
    (tmp_path / "unused.swift").touch()
    _, report = prepare_review(str(tmp_path), [document])
    assert report["inventory"]["languages"] == {"Swift": 1}
    assert report["findings_by_language"] == {"Python": 1}
    assert report["source"] == "existing reports"


def test_review_rejects_wrong_commit(monkeypatch, document):
    from guardpost.review import prepare_review
    monkeypatch.setattr("guardpost.review.clone_inventory",
                        lambda url: {"commit": "new", "repository": "a/b"})
    document["runs"][0]["versionControlProvenance"] = [{"revisionId": "old"}]
    with pytest.raises(ValueError, match="revision"):
        prepare_review("https://github.com/a/b", [document])


def test_direct_sarif(client, document):
    document["properties"] = {"name": "sample"}
    saved = client.post("/api/scans", json=document)
    assert saved.status_code == 201
    url = "/api/scans/" + saved.json["scan_id"] + "/report/sarif"
    assert client.get(url).json == document


def test_index_out_of_range(client, document):
    result = document["runs"][0]["results"][0]
    result["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": -1}
    assert client.post("/api/scans", json=document).status_code == 400
    assert not client.get("/api/scans").json


@pytest.mark.parametrize("problem", [
    {"properties": {"metricResults": [
        {"ruleId": "rust/summary/number-of-files-extracted-with-errors", "value": 1}]}},
    {"invocations": [{"toolExecutionNotifications": [
        {"level": "warning", "message": {"text": "Compiler error: "}}]}]},
])
def test_incomplete_analysis_rejected(client, document, problem):
    document["runs"][0].update(problem)
    assert client.post("/api/scans", json=document).status_code == 400
    assert client.get("/api/scans").json == []
