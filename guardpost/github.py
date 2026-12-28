"""GitHub metadata and temporary default-branch clones for inventory."""
from collections import Counter
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from .inventory import LANG, SKIP


def repository_name(url):
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,104})/?", url)
    if not match:
        raise ValueError("Use https://github.com/owner/repository")
    owner, name = match.groups()
    name = name.removesuffix(".git")
    if not name.strip(".") or len(name) > 100:
        raise ValueError("Invalid repository name.")
    return f"{owner}/{name}"


def languages(url):
    slug = repository_name(url)
    request = Request(f"https://api.github.com/repos/{slug}/languages",
                      headers={"User-Agent": "GuardPost-local", "Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=12) as response:
        data = json.loads(response.read(100000))
    return {"repository": slug, "bytes": data}


def summarize(tree):
    counts = Counter()
    other = Counter()
    file_types = {".html": "HTML", ".htm": "HTML", ".css": "CSS", ".md": "Markdown",
                  ".json": "JSON", ".yaml": "YAML", ".yml": "YAML", ".txt": "Text"}
    total = 0
    for record in tree.split(b"\0"):
        if not record:
            continue
        description, raw_path = record.split(b"\t", 1)
        if description.split()[0] not in (b"100644", b"100755"):
            continue
        path = PurePosixPath(os.fsdecode(raw_path))
        if SKIP.intersection(path.parts[:-1]):
            continue
        total += 1
        language = LANG.get(path.suffix.lower())
        if language:
            counts[language] += 1
        else:
            other[file_types.get(path.suffix.lower(), "Other")] += 1
    return {"languages": dict(counts), "other": dict(other),
            "files": total, "recognized": counts.total()}


def clone_inventory(url):
    slug = repository_name(url)
    with TemporaryDirectory(prefix="guardpost-git-") as folder:
        root = Path(folder)
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never",
                   GIT_LFS_SKIP_SMUDGE="1", GIT_ALLOW_PROTOCOL="https")

        def git(*args):
            return subprocess.run(
                ["git", "-c", "http.followRedirects=false", "-c", "core.hooksPath=disabled",
                 *args], cwd=root, env=env, check=True, timeout=90,
                stdin=subprocess.DEVNULL, capture_output=True,
            ).stdout

        git("clone", "--no-checkout", "--depth=1", "--single-branch", "--no-tags",
            "--filter=blob:none", "--", f"https://github.com/{slug}.git", "repo")
        commit = git("-C", "repo", "rev-parse", "--verify", "HEAD").decode().strip()
        tree = git("-C", "repo", "ls-tree", "-rz", "HEAD")
        return {"repository": slug, "commit": commit, **summarize(tree)}
