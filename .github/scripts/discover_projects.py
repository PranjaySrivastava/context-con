#!/usr/bin/env python3
"""
Discovers subproject folders across the repository by manifest files and writes
GitHub Actions step outputs for dynamic multi-folder CI/CD matrices.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

EXCLUDED_DIRS = {
    ".git",
    ".github",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
}


def find_project_dirs(root: Path) -> dict[str, list[str]]:
    found: dict[str, set[str]] = {
        "node": set(),
        "python": set(),
        "java": set(),
        "go": set(),
        "docker": set(),
    }

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        rel = Path(dirpath).relative_to(root).as_posix() or "."
        file_set = set(filenames)

        if "package.json" in file_set:
            found["node"].add(rel)
        if "pyproject.toml" in file_set or "requirements.txt" in file_set:
            found["python"].add(rel)
        if any(f in file_set for f in ("pom.xml", "build.gradle", "build.gradle.kts")):
            found["java"].add(rel)
        if "go.mod" in file_set:
            found["go"].add(rel)
        if "Dockerfile" in file_set:
            found["docker"].add(rel)

    return {key: sorted(vals) for key, vals in found.items()}


def main() -> None:
    root = Path.cwd()
    projects = find_project_dirs(root)
    github_output = os.environ.get("GITHUB_OUTPUT")

    lines: list[str] = []
    for key, dirs in projects.items():
        lines.append(f"{key}_dirs={json.dumps(dirs)}")
        lines.append(f"has_{key}={'true' if dirs else 'false'}")

    output_text = "\n".join(lines) + "\n"
    print(output_text)

    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(output_text)


if __name__ == "__main__":
    main()
