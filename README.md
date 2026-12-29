# Multi-language CodeQL reports for GuardPost

## What this prototype does

A local folder or GitHub URL provides a language inventory. Existing CodeQL SARIF files provide the security evidence. GuardPost can merge those reports, compare them with a supplied SAST export and show the results in the desktop dashboard. The automatic security checks are restricted to built-in regression examples. A language appearing in an inventory does not establish that CodeQL analyzed it.

## Setup on Windows

Use Python 3.12 or later, Git and the project directory in VS Code. The existing local environment is ready. For a new checkout, run these commands in PowerShell.

~~~powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium
~~~

Flask is the only runtime package needed for report review. The fixed example runner and local quality checks use the Windows CodeQL bundle installed at %LOCALAPPDATA%\GuardPost\v2.27.7\codeql. The CLI is separately licensed. Some extractors require build tools or may request a temporary SDK download. Use trusted inputs. Do not expose this local development server to the network.

## Desktop workflow

1. Start with F5 in VS Code or run Start-GuardPost.cmd. Use a single instance at http://127.0.0.1:51873/.
2. Select **Explore GitHub** and enter an HTTPS repository URL. **Count files** reads the default branch through a temporary, shallow Git clone. It skips submodules, links and common dependency folders. **View languages** uses the public GitHub language API. For a local directory, use the command below with the server stopped, then select **Run checks → Detect languages**.
3. Select **Import report**. Choose one or more CodeQL SARIF files from the same project and revision. Optionally supply a GuardPost SARIF file or a JSON finding list. The combined request must fit within 16 MiB.
4. Select **Create report** and open each finding for its location, source evidence, CWE references and available recommendations. Use **Download** to export JSON or SARIF. **History** retains access to the latest 100 records. SQLite stores the original CodeQL runs and consolidated reports locally in reports.sqlite3.
5. To demonstrate comparison, select codeql.sarif from the supplied examples and use guardpost-demo.json as the second file. That baseline is synthetic. Never attach it to an actual repository assessment.

~~~powershell
.\.venv\Scripts\python.exe app.py --repo "C:\path\to\project"
~~~

**Run checks → Check code quality** reads local Python, JavaScript and TypeScript files, including untracked files. It creates separate Python and JavaScript/TypeScript databases. The maximum snapshot size is 5,000 files or 50 MiB. **Try the security demo** checks the fixed Python and JavaScript/TypeScript examples. **View language checks** opens the last combined example report and shows any missing coverage. Neither option analyzes the configured repository for vulnerabilities.

## Command-line review

For an offline comparison, pass a local folder and existing CodeQL reports from the corresponding revision. An HTTPS GitHub URL can replace the folder. Relative paths below assume you are in the project root.

~~~powershell
.\.venv\Scripts\python.exe -m guardpost.review "C:\path\to\project" "C:\reports\python.sarif" "C:\reports\javascript.sarif" --guardpost "C:\reports\guardpost.json" --output reports/review
~~~

The command writes assessment.json and codeql.sarif. It does not execute repository code. Inventory is independent of report coverage. It checks GitHub URLs against the default branch commit when SARIF provenance is present. Local directories and reports without provenance require manual revision verification. Keep separate output directories for different assessments.

## GuardPost integration

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | /api/inventory | Count recognized local source files |
| POST | /api/github/clone | Count files from the supplied GitHub URL |
| POST | /api/scans | Consolidate a CodeQL SARIF document or list, plus optional GuardPost results |
| GET | /api/scans | Retrieve history |
| GET | /api/scans/{id}/findings | Get normalized findings |
| GET | /api/scans/{id}/comparison | Get shared and unique finding counts |
| GET | /api/scans/{id}/report/json | Download the consolidated assessment |
| GET | /api/scans/{id}/report/sarif | Download CodeQL runs with their original evidence |

POST /api/scans accepts a JSON object with either sarif (one SARIF document) or reports (an array of SARIF documents). Use guardpost for the optional comparison input. See samples/request.json and samples/guardpost-demo.json. URLs use a JSON object with a url field. A successful import returns HTTP 201 and a scan_id. Failed invocations and conflicting declared repository or revision identifiers are rejected. The app does not connect to a production GuardPost service.

Each normalized GuardPost row requires rule, file, line, severity and message. recommendation is optional. Severity values are critical, high, medium, low or unknown. SARIF input uses version 2.1.0, ruleId, message.text and the first physical location. An exact match requires the same rule identifier, relative path and start line. Path matching is case-sensitive and normalizes slash direction and leading ./ prefixes. Map tool-specific IDs before comparison. Locations without a path or line remain separate. Combined findings retain both sets of evidence and the highest severity. Missing baselines produce a null comparison. An empty list means an explicitly empty baseline.

CodeQL security scores use thresholds 9, 7 and 4 for critical, high and medium. Other positive scores are low. When scores are unavailable, error, warning and note map to high, medium and low. Unavailable severity remains unknown. Recommendations come from supplied help, the baseline or a small curated mapping. Missing guidance stays null. JSON includes counts of reported data flows. The complete paths remain in the CodeQL SARIF. SARIF export contains CodeQL evidence only. GuardPost evidence and comparison counts are in JSON.

## Windows example toolchains

The example runner uses CodeQL 2.27.7. On this computer the SDKs are scoped to GuardPost under `%LOCALAPPDATA%\GuardPost\toolchains`. The runner prepends the following directories to its own PATH. A new checkout does not include binaries.

| Folder | Tool |
| --- | --- |
| go/bin | Go 1.27.5 |
| dotnet | .NET SDK 10.0.405 |
| kotlinc/bin | Kotlin JVM compiler 2.2.21, with the bundle's Java extractor JDK |
| cargo/bin and rustup | Rustup, Cargo, Rust and standard-library sources |

These examples use fixed source strings and temporary projects. Go and Rust dependency resolution is offline. CodeQL may obtain additional extractor components during setup. On another machine, configure equivalent toolchains before generating the fixture set. The Kotlin example needs the bundled Windows JDK. Swift extraction requires macOS and is not verified on Windows.

## Reproduce and validate

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m guardpost.examples
.\.venv\Scripts\python.exe -m pytest -q tests/report_browser_check.py
~~~

To retry selected examples, use `python -m guardpost.examples --only csharp go kotlin rust` in the project environment. Run one example generation job at a time. A partial refresh retains other families from the last manifest. The separate live quality test is `python -m pytest -q tests/live_check.py`. With the dashboard running, use `python -m pytest -q tests/browser_check.py` to verify GitHub inventory, the short demo and desktop exports.

The fixed example runner writes per-family SARIF and JSON, coverage.json, codeql.sarif, codeql.json and comparison.json under reports/examples. Allow several minutes. Consult coverage.json for the current run before using individual files. Failed and skipped checks are excluded from the aggregate. A successful empty sample only verifies that the tool completed. It provides no assurance for a real repository. The desktop comparison test requires the generated example reports, including Python and JavaScript and a free port 51873. It uses an isolated database. The default test suite runs offline.

## Verified sample coverage on this Windows computer

| Requested language group | Evaluation |
| --- | --- |
| Python | One intentional certificate validation finding |
| JavaScript and TypeScript | Both files extracted, one intentional JavaScript finding |
| Java | Sample completed using the bundled minimal JDK |
| C and C++ | C and C++ files both extracted |
| Ruby | Sample completed |
| C# and .NET | Compiled with .NET 10, one file extracted |
| Go | Go module compiled, one file extracted |
| Rust | One Rust library file extracted without errors |
| Kotlin | Compiled with kotlinc and extracted by the Java/Kotlin pack |
| Swift | No macOS toolchain tested |

Nine verified CodeQL runs produced two findings. The synthetic GuardPost comparison adds one unique finding and matches one CodeQL finding. Only the two CodeQL findings are actual tool output. This is a partial evaluation of fixed examples.

## License

GuardPost uses the [MIT License](LICENSE). GitHub CodeQL is governed by its [own terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md).
