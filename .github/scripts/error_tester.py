#!/usr/bin/env python3
"""
Automated Error Tester for multi-folder repositories.

Scans all folders in the repository for:
- Unresolved git merge conflict markers
- Accidentally committed secrets / .env files
- Oversized files (> 10 MB)
- Syntax errors in JSON, YAML, XML, TOML, and Python files
- CODEOWNERS formatting and validity
"""

from __future__ import annotations

import json
import os
import py_compile
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

EXCLUDED_DIRS = {
    ".git",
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
    ".pytest_cache",
    ".mypy_cache",
}

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB

CONFLICT_PATTERNS = [
    re.compile(r"^<{7}(?:\s|$)"),
    re.compile(r"^={7}$"),
    re.compile(r"^>{7}(?:\s|$)"),
]

SECRET_PATTERNS = [
    (
        "Private Key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

ALLOWED_ENV_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}


def emit_error(file_path: Path, message: str, line: int | None = None) -> None:
    rel = file_path.as_posix()
    if line is not None:
        print(f"::error file={rel},line={line}::{message}")
    else:
        print(f"::error file={rel}::{message}")


def iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for filename in filenames:
            files.append(Path(dirpath) / filename)
    return files


def check_env_and_size(file_path: Path, rel: Path, errors: list[str]) -> None:
    name = file_path.name
    if (name == ".env" or name.startswith(".env.")) and name not in ALLOWED_ENV_NAMES:
        msg = (
            f"Sensitive env file committed: {rel.as_posix()} (use .env.example instead)"
        )
        emit_error(rel, msg)
        errors.append(msg)

    size = file_path.stat().st_size
    if size > MAX_FILE_SIZE_BYTES:
        mb = size / (1024 * 1024)
        msg = f"File exceeds 10 MB limit ({mb:.2f} MB): {rel.as_posix()}"
        emit_error(rel, msg)
        errors.append(msg)


def check_text_patterns(file_path: Path, rel: Path, errors: list[str]) -> str | None:
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        msg = f"Unable to read file {rel.as_posix()}: {exc}"
        emit_error(rel, msg)
        errors.append(msg)
        return None

    if b"\x00" in raw[:4096]:
        return None  # Binary file; skip text checks

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    is_self = rel.as_posix() == ".github/scripts/error_tester.py"
    for idx, line in enumerate(text.splitlines(), start=1):
        if not is_self and any(pat.match(line) for pat in CONFLICT_PATTERNS):
            msg = f"Unresolved merge conflict marker in {rel.as_posix()}:{idx}"
            emit_error(rel, msg, line=idx)
            errors.append(msg)

        if not is_self:
            for label, pat in SECRET_PATTERNS:
                if pat.search(line):
                    msg = f"Potential {label} committed in {rel.as_posix()}:{idx}"
                    emit_error(rel, msg, line=idx)
                    errors.append(msg)

    return text


def check_syntax(file_path: Path, rel: Path, text: str, errors: list[str]) -> None:
    suffix = file_path.suffix.lower()

    if suffix == ".json":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            msg = f"Invalid JSON in {rel.as_posix()}:{exc.lineno}: {exc.msg}"
            emit_error(rel, msg, line=exc.lineno)
            errors.append(msg)

    elif suffix in {".yml", ".yaml"}:
        if yaml is not None:
            try:
                list(yaml.safe_load_all(text))
            except yaml.YAMLError as exc:
                line = getattr(getattr(exc, "problem_mark", None), "line", None)
                line_num = line + 1 if isinstance(line, int) else None
                msg = f"Invalid YAML in {rel.as_posix()}: {exc}"
                emit_error(rel, msg, line=line_num)
                errors.append(msg)

    elif suffix == ".xml":
        try:
            ET.fromstring(text)  # nosec B314 - local repo XML syntax check only
        except ET.ParseError as exc:
            line_num = exc.position[0] if hasattr(exc, "position") else None
            msg = f"Invalid XML in {rel.as_posix()}: {exc}"
            emit_error(rel, msg, line=line_num)
            errors.append(msg)

    elif suffix == ".toml":
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            msg = f"Invalid TOML in {rel.as_posix()}: {exc}"
            emit_error(rel, msg)
            errors.append(msg)

    elif suffix == ".py":
        try:
            py_compile.compile(str(file_path), doraise=True)
        except py_compile.PyCompileError as exc:
            msg = f"Python syntax error in {rel.as_posix()}: {exc.msg}"
            emit_error(rel, msg)
            errors.append(msg)


def check_codeowners(root: Path, errors: list[str]) -> None:
    codeowners = root / ".github" / "CODEOWNERS"
    rel = Path(".github/CODEOWNERS")
    if not codeowners.exists():
        msg = "Missing .github/CODEOWNERS file"
        emit_error(rel, msg)
        errors.append(msg)
        return

    lines = codeowners.read_text(encoding="utf-8").splitlines()
    rule_count = 0
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 2:
            msg = f"CODEOWNERS rule missing owner on line {idx}: {stripped}"
            emit_error(rel, msg, line=idx)
            errors.append(msg)
            continue
        owners = parts[1:]
        invalid_owners = [o for o in owners if not o.startswith("@") and "@" not in o]
        if invalid_owners:
            msg = f"Invalid CODEOWNERS handle(s) {invalid_owners} on line {idx}"
            emit_error(rel, msg, line=idx)
            errors.append(msg)
            continue
        rule_count += 1

    if rule_count == 0:
        msg = ".github/CODEOWNERS must define at least one ownership rule"
        emit_error(rel, msg)
        errors.append(msg)


def main() -> int:
    root = Path.cwd()
    files = iter_repo_files(root)
    errors: list[str] = []

    for file_path in files:
        rel = file_path.relative_to(root)
        check_env_and_size(file_path, rel, errors)
        text = check_text_patterns(file_path, rel, errors)
        if text is not None:
            check_syntax(file_path, rel, text, errors)

    check_codeowners(root, errors)

    print(f"Scanned {len(files)} file(s) across all folders.")
    if errors:
        print(f"\nAutomated Error Tester found {len(errors)} error(s):")
        for err in errors:
            print(f" - {err}")
        return 1

    print("Automated Error Tester passed with 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
