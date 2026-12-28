import os
import json
from collections import Counter
from pathlib import Path
import argparse

GROUPS = {
    "Python": "py", "JavaScript": "js jsx mjs cjs", "TypeScript": "ts tsx mts cts",
    "Java": "java", "Kotlin": "kt kts", "C/C++": "c cc cpp cxx h hpp hh hxx",
    "C#": "cs", "Go": "go", "Ruby": "rb", "Rust": "rs", "Swift": "swift",
}
LANG = {"." + ext: name for name, group in GROUPS.items() for ext in group.split()}
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "vendor", "target"}


def inventory(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a project directory")
    counts = Counter()
    errors = []
    for folder, dirs, files in os.walk(root, onerror=lambda e: errors.append(e.filename)):
        base = Path(folder)
        dirs[:] = [d for d in dirs if d not in SKIP and not (base/d).is_symlink()
                   and not (base/d).is_junction()]
        for file in files:
            path = base / file
            language = LANG.get(path.suffix.lower())
            if language and not path.is_symlink():
                counts[language] += 1
    return {"languages": dict(sorted(counts.items())), "total_files": counts.total(),
            "unreadable": errors}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    print(json.dumps(inventory(parser.parse_args().directory), indent=2))
