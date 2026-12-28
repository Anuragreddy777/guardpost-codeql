# GuardPost

Open [the dashboard](http://127.0.0.1:51873/) or double-click Start-GuardPost.cmd when stopped. Run one server at a time. This local Flask development app has no authentication. Keep it on loopback.

## Workflows

- **Run checks → Security regression test** runs the installed CodeQL suites on three fixed source samples. Two deliberately disabled certificate checks should be flagged. The sample files are analyzed as text and never executed. This verifies the installation. It does not assess the local project or a GitHub URL.
- **Run checks → Code quality** reads the configured local working tree. Python and JavaScript/TypeScript use separate CodeQL databases. The default folder is samples/demo. With the server stopped, start a different trusted working tree with the command below.
- **GitHub repository** accepts an HTTPS github.com owner/repository URL. Clone & inspect makes a temporary shallow, blob-filtered clone without checking out files. It counts regular files in the default branch tree, excluding dependency folders listed in inventory.py, links and submodules. It displays the commit and removes the clone. Private access depends on previously configured Git credentials. Language shares reads public GitHub metadata. Neither action executes code or performs a security scan.
- **Import report** accepts existing CodeQL SARIF 2.1.0 or normalized combined JSON up to 16 MiB. Try samples/request.json. History displays the last 100 reports. Original SARIF and normalized JSON are downloadable.

~~~powershell
.\.venv\Scripts\python.exe app.py --repo "C:\path\to\local-project"
~~~

## Development

Open this directory in VS Code. The workspace selects .venv, configures pytest and provides an F5 launch profile. Requires Python 3.12+, Git for the integration test and CodeQL at %LOCALAPPDATA%\GuardPost\v2.27.7\codeql\codeql.exe. For a fresh checkout, install the CodeQL bundle at that location and set up the virtual environment from the project root.

~~~powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium
~~~

For runtime only, use requirements.txt and skip Chromium. Run the following checks from the project root.

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pytest -s tests/live_check.py
.\.venv\Scripts\python.exe -m guardpost.inventory samples/demo
~~~

The first command runs offline tests. The second checks a temporary Python Git repository before and after removing an unused import. The third prints an extension inventory.

## Project map

| Location | Responsibility |
| --- | --- |
| app.py | Flask routes, request checks and SQLite history |
| guardpost/scanner.py | Local quality analysis and temporary copies |
| guardpost/checks.py | Fixed security regression samples |
| guardpost/github.py | Temporary Git clones and language metadata |
| guardpost/inventory.py | Local extension inventory |
| guardpost/reports.py | SARIF normalization and optional comparison |
| templates and static | Dashboard markup, styling and interactions |
| tests and samples | Automated checks and example inputs |

## Limits

Only use trusted local folders. The scanner includes untracked and ignored source files, skips linked paths and common dependency directories, and caps snapshots at 5,000 files or 50 MiB. CLI steps time out after ten minutes each. Scans are synchronous and one runs at a time. Reports can contain sensitive paths and messages. They persist in reports.sqlite3.

Comparison expects matched rule IDs, relative paths and start lines for the same revision. Missing locations remain separate. The optional GuardPost schema is provisional. No direct connection to a production GuardPost instance is configured.


## Browser verification

With the dashboard running, Playwright and Chromium installed, run
`.\.venv\Scripts\python.exe -m pytest -q tests/browser_check.py`.
This optional test contacts GitHub for two public example inventories, runs the fixed local CodeQL checks, and adds a sample report to local history. It verifies the two exports and checks for horizontal overflow on small screens. It does not send the test sources or reports to GitHub.

Set `GUARDPOST_TEST_REPO` to an accessible owner/repository slug to include a private multi-language GuardPost checkout in the browser inventory test. Git Credential Manager must already be signed in. Never store credentials in this repository.

## License

GuardPost is released under the [MIT License](LICENSE). GitHub CodeQL is a separate dependency governed by its [own terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md).
