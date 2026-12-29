from pathlib import Path
import subprocess
from threading import Lock
from guardpost.checks import check_samples
from guardpost.github import clone_inventory, languages
from guardpost.scanner import analyze, CLI
import json
import sqlite3
from contextlib import closing
from uuid import uuid4

from flask import Flask, abort, jsonify, request, render_template
from guardpost.inventory import inventory
from guardpost.reports import consolidate, merge_reports


def create_app(database="reports.sqlite3", repository=None):
    root = Path(repository or Path(__file__).parent / "samples/demo").resolve(strict=True)
    lock = Lock()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

    def query(sql, params=()):
        with closing(sqlite3.connect(database)) as db, db:
            db.row_factory = sqlite3.Row
            return db.execute(sql, params).fetchall()

    query("""CREATE TABLE IF NOT EXISTS reports (
          id TEXT PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP,
          total INTEGER, report TEXT, sarif TEXT)""")

    @app.get("/")
    def dashboard():
        return render_template("index.html", repository=root.name)

    @app.get("/api/health")
    def health():
        return {"status": "ok", "codeql": CLI.is_file(), "repository": root.name}

    @app.before_request
    def validate_host():
        if request.host not in {"127.0.0.1:51873", "localhost:51873", "localhost"}:
            abort(403)
        if request.headers.get("Origin") not in (None, request.host_url.rstrip("/")):
            abort(403)

    @app.get("/api/inventory")
    def local_inventory():
        result = inventory(root)
        return {"repository": root.name, "languages": result["languages"],
                "total_files": result["total_files"], "unreadable": len(result["unreadable"])}

    @app.post("/api/github/clone")
    @app.post("/api/github")
    def github():
        data = request.get_json()
        if not isinstance(data, dict) or not isinstance(data.get("url"), str):
            return {"error": "Enter a GitHub URL."}, 400
        try:
            url = data["url"].strip()
            if request.path == "/api/github":
                return languages(url)
            if not lock.acquire(blocking=False):
                return {"error": "Repository work is already in progress."}, 409
            try:
                return clone_inventory(url)
            finally:
                lock.release()
        except subprocess.TimeoutExpired:
            return {"error": "Git timed out. Check the network and try again."}, 504
        except subprocess.CalledProcessError:
            return {"error": "Clone failed. Check the URL, Git access and default branch."}, 422
        except ValueError as exc:
            return {"error": str(exc)}, 400
        except OSError:
            return {"error": "GitHub unavailable. Check repository visibility and rate limits."}, 502

    @app.post("/api/examples")
    def examples():
        if request.get_json() != {}:
            return {"error": "Only the bundled example results can be opened."}, 400
        folder = Path(__file__).parent / "reports/examples"
        try:
            coverage = json.loads((folder / "coverage.json").read_text(encoding="utf-8"))
            sarif = json.loads((folder / "codeql.sarif").read_text(encoding="utf-8"))
            completed = [key for key, item in coverage.items() if isinstance(item, dict)]
            if not completed or len(completed) != len(sarif["runs"]) or any(
                "findings" not in coverage[key] for key in completed
            ):
                return {"error": "The example reports are still being generated."}, 409
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {"error": "Generate the fixed reports with python -m guardpost.examples first."}, 404
        return save({"sarif": sarif}, {
            "status": "partial" if len(completed) != len(coverage) else "completed",
            "repository": "Language samples", "source": "fixed samples",
            "suite": "Security extended", "coverage": coverage,
        })

    @app.post("/api/live")
    @app.post("/api/check")
    def live():
        if request.get_json() != {}:
            return {"error": "Repository must be configured at startup."}, 400
        if not lock.acquire(blocking=False):
            return {"error": "A scan is already running."}, 409
        try:
            if request.path == "/api/check":
                return save({"sarif": check_samples()}, {
                    "status": "completed", "repository": "Security samples",
                    "languages": {"Python": 1, "JavaScript": 1, "TypeScript": 1},
                    "suite": "Security extended"})
            sarif, languages = analyze(root)
            return save({"sarif": sarif}, {"status": "completed", "repository": root.name,
                         "languages": languages, "suite": "Code quality"})
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
            app.logger.exception("Local scan failed")
            return {"error": "Analysis failed. Check the server log and Python sources."}, 500
        finally:
            lock.release()

    @app.post("/api/scans")
    def submit():
        data = request.get_json()
        if isinstance(data, dict) and data.get("version") == "2.1.0" and "runs" in data:
            data = {"sarif": data}
        return save(data, {})

    def save(data, metadata):
        try:
            if isinstance(data, dict) and "reports" in data:
                if "sarif" in data:
                    raise ValueError
                data["sarif"] = merge_reports(data["reports"])
            report = consolidate(data)
            report.update(metadata)
            report["scan_id"] = uid = uuid4().hex
            params = (uid, report["summary"]["total"], json.dumps(report, allow_nan=False),
                      json.dumps(data["sarif"], allow_nan=False))
        except (TypeError, KeyError, AttributeError, ValueError, OverflowError):
            return {"error": "Use successful CodeQL SARIF 2.1.0 runs from one revision and an optional GuardPost SARIF or finding list."}, 400
        query("INSERT INTO reports(id,total,report,sarif) VALUES(?,?,?,?)", params)
        return report, 201

    @app.get("/api/scans")
    def history():
        return jsonify([dict(row) for row in query(
            "SELECT id AS scan_id, created, total, json_extract(report, '$.repository') AS repository, json_extract(report, '$.suite') AS suite FROM reports ORDER BY rowid DESC LIMIT 100")])

    @app.get("/api/scans/<uid>")
    @app.get("/api/scans/<uid>/<part>")
    @app.get("/api/scans/<uid>/report/<kind>")
    def detail(uid, part=None, kind=None):
        if kind not in (None, "json", "sarif") or part not in (None, "status", "findings", "comparison"):
            abort(404)
        column = "sarif" if kind == "sarif" else "report"
        rows = query(f"SELECT {column} FROM reports WHERE id=?", (uid,))
        if not rows:
            abort(404)
        raw = rows[0][0]
        if part:
            return jsonify(json.loads(raw)[part])
        response = app.response_class(raw, mimetype="application/json")
        if kind:
            response.headers["Content-Disposition"] = f'attachment; filename="{uid}.{kind}"'
        return response

    return app


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, help="Trusted local working tree")
    create_app(repository=parser.parse_args().repo).run(host="127.0.0.1", port=51873)
