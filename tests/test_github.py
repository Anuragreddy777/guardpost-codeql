import subprocess

from app import create_app
from guardpost.github import repository_name, summarize


def test_inventory():
    records = [
        ("100644", "src/test.py"), ("100644", "src/test.js"), ("100755", "test.ts"),
        ("100644", "src/test.java"), ("100644", "index.html"), ("100644", "README.md"),
        ("120000", "link.py"), ("160000", "module"), ("100644", "vendor/skip.go")
    ]
    tree = b"".join(f"{mode} blob abc\t{path}\0".encode() for mode, path in records)
    assert summarize(tree) == {
        "languages": {"Python": 1, "JavaScript": 1, "TypeScript": 1, "Java": 1},
        "other": {"HTML": 1, "Markdown": 1}, "files": 6, "recognized": 4,
    }


def test_url():
    assert repository_name("https://github.com/owner/repo.git/") == "owner/repo"


def test_clone_failure_unlocks(monkeypatch, tmp_path):
    client = create_app(tmp_path / "db").test_client()
    endpoint = "/api/github/clone"
    assert client.post(endpoint, json={"url": "file:///tmp"}).status_code == 400
    def timeout(url):
        raise subprocess.TimeoutExpired("git", 90)
    monkeypatch.setattr("app.clone_inventory", timeout)
    assert client.post(endpoint, json={"url": "https://github.com/o/r"}).status_code == 504
    monkeypatch.setattr("app.clone_inventory", lambda url: {"files": 4})
    assert client.post(endpoint, json={"url": "https://github.com/o/r"}).json == {"files": 4}
    assert client.get("/api/scans").json == []
