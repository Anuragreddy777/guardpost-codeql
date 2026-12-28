import json
from pathlib import Path
import pytest
from app import create_app
from guardpost.inventory import inventory
from guardpost.reports import consolidate


@pytest.fixture
def sample():
    return json.loads(Path("samples/request.json").read_text())


def test_api(tmp_path, sample):
    db = tmp_path / "data.db"
    client = create_app(db).test_client()
    response = client.post("/api/scans", json=sample)
    assert response.status_code == 201
    report = response.json
    assert report["comparison"] == {"both": 1, "guardpost_only": 1, "codeql_only": 0}
    assert report["summary"] == {"total": 2, "severity": {"high": 1, "low": 1}}
    client = create_app(db).test_client()
    url = "/api/scans/" + report["scan_id"]
    assert client.get(url + "/report/json").json == report
    assert client.get(url + "/report/sarif").json == sample["sarif"]
    assert client.get("/api/scans").json[0]["total"] == 2
    assert client.get("/api/scans/missing").status_code == 404


def test_no_baseline(sample):
    del sample["guardpost"]
    report = consolidate(sample)
    assert report["comparison"] is None
    assert report["summary"]["severity"] == {"medium": 1}


def test_missing_location(sample):
    result = sample["sarif"]["runs"][0]["results"][0]
    del result["locations"]
    sample["sarif"]["runs"][0]["results"].append(result)
    assert consolidate(sample)["summary"]["total"] == 4


@pytest.mark.parametrize("bad", [{}, None, {"runs": [], "version": "2.1.0"}])
def test_invalid(tmp_path, bad):
    client = create_app(tmp_path / "test.db").test_client()
    assert client.post("/api/scans", json={"sarif": bad}).status_code == 400
    assert client.get("/api/scans").json == []


def test_inventory(tmp_path):
    (tmp_path / "node_modules").mkdir()
    for name in ("node_modules/a.js", "b.TSX", "c.py", "readme.md"):
        (tmp_path / name).touch()
    assert inventory(tmp_path)["languages"] == {"TypeScript": 1, "Python": 1}


def test_live(tmp_path, monkeypatch, sample):
    client = create_app(tmp_path / "data.db", tmp_path).test_client()
    def analyze(root):
        assert root == tmp_path
        assert client.post("/api/live", json={}).status_code == 409
        return sample["sarif"], {"Python": 1}
    monkeypatch.setattr("app.analyze", analyze)
    assert client.post("/api/live", json={"path": "."}).status_code == 400
    assert client.post("/api/live", json={}, headers={"Origin": "https://example.org"}).status_code == 403
    response = client.post("/api/live", json={})
    assert response.status_code == 201
    assert response.json["status"] == "completed"
    assert response.json["repository"] == tmp_path.name
    assert client.get("/api/scans").json[0]["repository"] == tmp_path.name


def test_failure(tmp_path, monkeypatch):
    def fail(root):
        raise RuntimeError()
    monkeypatch.setattr("app.analyze", fail)
    client = create_app(tmp_path / "data.db").test_client()
    for _ in range(2):
        assert client.post("/api/live", json={}).status_code == 500
    assert client.get("/api/scans").json == []


def test_sources(tmp_path):
    from guardpost.scanner import snapshot
    root = tmp_path / "root"
    target = tmp_path / "copy"
    (root / ".venv").mkdir(parents=True)
    (root / ".venv/skip.py").touch()
    (root / "note.txt").touch()
    with pytest.raises(ValueError):
        snapshot(root, target)
    (root / "test.py").write_text("print(1)")
    assert snapshot(root, target) == 1
    assert list(target.iterdir()) == [target / "test.py"]



@pytest.mark.parametrize("url", [
    "http://github.com/a/b", "https://github.com.example.org/a/b",
    "https://github.com/a/b/tree/main", "https://github.com/a/..",
    "https://github.com/a/b?token=test", "https://github.com/a/%2f"
])
def test_invalid_repository(url, tmp_path):
    client = create_app(tmp_path / "data.db").test_client()
    assert client.post("/api/github", json={"url": url}).status_code == 400


def test_sample_is_fixed(tmp_path, monkeypatch, sample):
    client = create_app(tmp_path / "data.db").test_client()
    monkeypatch.setattr("app.check_samples", lambda: sample["sarif"])
    assert client.post("/api/check", json={"url":"https://github.com/a/b"}).status_code == 400
    result = client.post("/api/check", json={})
    assert result.status_code == 201
    assert result.json["suite"] == "Security extended"
    assert result.json["repository"] == "Security samples"


def test_mixed_snapshot(tmp_path):
    from guardpost.scanner import snapshot
    root = tmp_path / "project"
    root.mkdir()
    for name in ["a.js", "b.py", "c.ts", "d.txt", "e.tsx"]:
        (root / name).touch()
    counts = {}
    assert snapshot(root, tmp_path / "out", counts) == 4
    assert counts == {"Python": 1, "JavaScript": 1, "TypeScript": 2}
