"""Optional live browser test. Uses public GitHub inventories and fixed local samples."""
from pathlib import Path
import json
import os

from playwright.sync_api import sync_playwright


def test_dashboard():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1320, "height": 810})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto("http://127.0.0.1:51873/")
        page.click('[data-open="github"]')
        projects = [("octocat/Spoon-Knife", "HTML"), ("pallets/flask", "Python")]
        private = os.getenv("GUARDPOST_TEST_REPO")
        if private:
            projects.append((private, "Python"))
        for name, expected in projects:
            page.fill("#url", "https://github.com/" + name)
            page.click('button[value="clone"]')
            page.wait_for_selector(".commit", timeout=100000)
            result = page.inner_text("#languages")
            assert name in result and expected in result
            if name == private:
                assert "JavaScript" in result and "TypeScript" in result
                assert page.locator(".commit").get_attribute("href").startswith(
                    f"https://github.com/{private}/commit/"
                )
        page.keyboard.press("Escape")
        page.click('[data-open="scan"]')
        with page.expect_response("**/api/check", timeout=900000) as response:
            page.click("#check")
        assert response.value.status == 201
        page.wait_for_selector('#status:text("Scan complete")')
        assert page.locator("summary").count() == 2
        formats = set()
        for link in page.locator(".formats a").all():
            if not link.is_visible():
                page.click(".results .actions button")
            with page.expect_download() as event:
                link.click()
            download = event.value
            formats.add(Path(download.suggested_filename).suffix)
            data = json.loads(download.path().read_bytes())
            if "runs" in data:
                assert len(data["runs"]) == 2
            else:
                assert data["summary"]["severity"] == {"high": 2}
        assert formats == {".json", ".sarif"}
        for width in (1280, 1600):
            page.set_viewport_size({"width": width, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not errors, errors
        browser.close()
