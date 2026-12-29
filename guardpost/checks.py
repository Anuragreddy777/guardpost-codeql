"""Run the bundled security suites on fixed, inert regression fixtures only."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from .scanner import BUNDLE, CLI

CASES = {
    "python": {"example.py": """import requests

def sample():
    return requests.get("https://example.invalid", verify=False)
"""},
    "javascript": {
        "example.js": """const https = require('https');
https.get('https://example.invalid', {rejectUnauthorized: false});
""",
        "label.ts": "export const label: string = 'fixture';",
    },
}


EXAMPLES = {
    "java": {"Hello.java": 'class Hello { static int value() { return 42; } }'},
    "csharp": {"Hello.cs": 'class Hello { public int Value() => 42; }'},
    "cpp": {"hello.cpp": "int value() { return 42; }", "hello.c": "int number(void) { return 7; }"},
    "kotlin": {"Hello.kt": "fun value(): Int = 42"},
    "ruby": {"hello.rb": 'def value\n  42\nend\n'},
    "go": {"hello.go": 'package hello\nfunc Value() int { return 42 }\n'},
    "rust": {"lib.rs": 'pub fn value() -> i32 { 42 }'},
}


CONFIG = {
    "go": {"go.mod": "module example.invalid/hello\n\ngo 1.22\n"},
    "rust": {"Cargo.toml": '[package]\nname="hello"\nversion="0.1.0"\nedition="2021"\n[lib]\npath="lib.rs"\n'},
    "csharp": {"Hello.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
               '<TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit>'
               '</PropertyGroup></Project>'},
}


def fixture_environment():
    tools = BUNDLE.parent.parent / "toolchains"
    env = os.environ.copy()
    bins = [tools / name for name in ("go/bin", "dotnet", "cargo/bin", "kotlinc/bin")]
    env["PATH"] = os.pathsep.join([*(str(path) for path in bins if path.is_dir()),
                                   sys.base_prefix, env["PATH"]])
    if (tools / "cargo").is_dir():
        env.update(CARGO_HOME=str(tools / "cargo"), RUSTUP_HOME=str(tools / "rustup"))
    if (tools / "dotnet").is_dir():
        env["DOTNET_ROOT"] = str(tools / "dotnet")
    env.update(GOPROXY="off", GOTOOLCHAIN="local", CARGO_NET_OFFLINE="true",
               DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    return env


def check_samples(family=None):
    fixtures = CASES if family is None else {family: {**CASES, **EXAMPLES}[family]}
    combined = {"version": "2.1.0", "runs": []}
    env = fixture_environment()
    for name, files in fixtures.items():
        language = "java" if name == "kotlin" else name
        mode = "--build-mode=none"
        if name == "go":
            mode = "--command=go build ./..."
        elif name == "kotlin":
            env["JAVA_HOME"] = str(BUNDLE / "java/tools/win64/jdk-extractor-java")
            mode = "--command=cmd.exe /d /c kotlinc.bat Hello.kt -d hello.jar"
        elif name == "csharp":
            mode = "--command=dotnet build Hello.csproj"
        with TemporaryDirectory(prefix="gp-test-") as folder:
            temp = Path(folder)
            source = temp / "sample"
            source.mkdir()
            for filename, text in {**files, **CONFIG.get(name, {})}.items():
                (source / filename).write_text(text, encoding="utf-8")
            db = temp / "db"
            report = temp / "results.sarif"
            for command in [
                ["create", db, f"--language={language}", mode, f"--source-root={source}"],
                ["analyze", db, f"codeql/{language}-queries:codeql-suites/{language}-security-extended.qls",
                 "--format=sarifv2.1.0", f"--output={report}", "--ram=2048"],
            ]:
                subprocess.run([CLI, "database", *command, "--threads=2"], cwd=temp,
                               env=env, check=True, timeout=600, stdin=subprocess.DEVNULL)
            runs = json.loads(report.read_text(encoding="utf-8"))["runs"]
            if not runs or any(not i.get("executionSuccessful", True)
                               for r in runs for i in r.get("invocations", [])):
                raise RuntimeError("Incomplete sample analysis")
            combined["runs"].extend(runs)
    return combined
