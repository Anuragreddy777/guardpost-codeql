"""Opt-in live integration test. Requires Git and the installed CodeQL bundle."""
import subprocess
from pathlib import Path

from app import create_app


def test_real_codeql(tmp_path):
    root = tmp_path / "hello"
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    file = root / "greeting.py"
    file.write_text(Path("samples/demo/greeting.py").read_text())
    subprocess.run(["git", "add", "greeting.py"], cwd=root, check=True)
    db = tmp_path / "history.sqlite3"
    client = create_app(db, root).test_client()

    def scan():
        response = client.post("/api/live", json={})
        assert response.status_code == 201, response.data
        report = response.json
        url = "/api/scans/" + report["scan_id"]
        assert client.get(url + "/report/json").json == report
        sarif = client.get(url + "/report/sarif").json
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "CodeQL"
        assert report["languages"] == {"Python": 1}
        print(report["summary"], [(f["rule"], f["line"]) for f in report["findings"]])
        return report

    before = scan()
    assert any(f["file"] == "greeting.py" and f["line"] == 1 for f in before["findings"])
    file.write_text(file.read_text().replace("import math\n", ""))
    after = scan()
    assert after["summary"]["total"] == 0
    assert len(create_app(db, root).test_client().get("/api/scans").json) == 2
