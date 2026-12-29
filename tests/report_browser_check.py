"""Desktop integration test against generated fixtures using an isolated SQLite file."""
import json
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from app import create_app


def test_report_review(tmp_path):
    app = create_app(tmp_path / "test.db")
    server = make_server("127.0.0.1", 51873, app)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 1024})
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.set_default_timeout(8000)
            page.goto("http://127.0.0.1:51873/")
            page.click('[data-open="scan"]')
            page.click('#inventory')
            page.wait_for_selector('#localCounts .measure')
            assert 'Python' in page.inner_text('#localCounts')
            page.click('#examples')
            page.wait_for_selector('.coverage')
            assert 'Swift' in page.inner_text('.coverage')
            assert 'built-in test files' in page.inner_text('article')
            page.click('[data-open="upload"]')
            directory = Path("reports/examples")
            coverage = json.loads((directory / "coverage.json").read_text(encoding="utf-8"))
            files = [directory / f"{key}.sarif" for key, value in coverage.items()
                     if isinstance(value, dict)]
            page.set_input_files('#file', files)
            page.set_input_files('#baseline', 'samples/guardpost-demo.json')
            page.click('#import button')
            page.wait_for_selector('h2:text("Imported findings")')
            assert page.locator('summary').count() == 3
            assert '1 shared' in page.inner_text('article')
            page.locator('summary').first.click()
            assert 'CWE-295' in page.inner_text('article')
            assert 'Recommendation' in page.inner_text('article')
            page.select_option('.controls select', 'high')
            assert page.locator('summary').count() == 2
            page.select_option('.controls select', '')
            for link in page.locator(".formats a").all():
                if not link.is_visible():
                    page.click(".results .actions button")
                with page.expect_download() as event:
                    link.click()
                data = json.loads(event.value.path().read_bytes())
                if 'runs' in data:
                    assert len(data['runs']) == len(files)
                else:
                    assert data['comparison'] == dict(both=1, codeql_only=1, guardpost_only=1)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
