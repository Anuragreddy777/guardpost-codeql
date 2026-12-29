"""Coverage checks for fixed samples. No SDKs required."""
import json
from pathlib import Path

import pytest

import app
from guardpost.examples import summarize_examples, write_json


@pytest.fixture
def demo(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "__file__", str(tmp_path / "app.py"))
    root = tmp_path / "reports" / "examples"
    root.mkdir(parents=True)
    client = app.create_app(tmp_path / "test.db", tmp_path).test_client()
    return root, client


def test_report_requires_generated_examples(demo):
    _, client = demo
    assert client.post("/api/examples", json={}).status_code == 404
    assert client.post("/api/examples", json={"repository": "."}).status_code == 400
    assert not client.get("/api/scans").json


def test_example_results_keep_failed_families_visible(demo):
    folder, client = demo
    doc = json.loads(Path("samples/request.json").read_text())["sarif"]
    write_json(folder / "python.sarif", doc)
    doc["runs"][0]["invocations"] = [{"executionSuccessful": False}]
    write_json(folder / "rust.sarif", doc)
    write_json(folder / "coverage.json", {
        "python": {"files": ["example.py"]},
        "rust": {"files": ["lib.rs"]},
        "swift": "Not run on Windows",
    })
    summarize_examples(folder)
    response = client.post("/api/examples", json={})
    assert response.status_code == 201
    report = response.json
    assert report["source"] == "fixed samples"
    assert report["status"] == "partial"
    assert report["codeql_runs"] == 1
    assert report["coverage"]["rust"].startswith("Excluded")
    assert report["coverage"]["python"]["findings"] == 1
    assert report["comparison"] is None
    assert report["coverage"]["swift"] == "Not run on Windows"


def test_prevent_stale_aggregate(demo):
    folder, client = demo
    doc = json.loads(Path("samples/request.json").read_text())["sarif"]
    write_json(folder / "codeql.sarif", doc)
    write_json(folder / "coverage.json", {"python": {"files": ["example.py"]}})
    assert client.post("/api/examples", json={}).status_code == 409
    assert not client.get("/api/scans").json


def test_generation_lock_released_after_failure(tmp_path):
    from guardpost.examples import generation_lock
    with pytest.raises(ValueError):
        with generation_lock(tmp_path):
            with pytest.raises(RuntimeError, match="refresh is active"):
                with generation_lock(tmp_path):
                    pytest.fail("overlapping generation was allowed")
            raise ValueError("interrupted")
    with generation_lock(tmp_path):
        pass
