#!/usr/bin/env python3
"""Universal offline CI guardrail checks (Python 3.12 stdlib only)."""

from __future__ import annotations

import fnmatch
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_FILE_BYTES = 500 * 1024

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "out",
    ".next",
    ".docusaurus",
    "__pycache__",
    "DerivedData",
    ".gradle",
    "vendor",
}

SKIP_JSON_NAMES = {
    "devcontainer.json",
    "package-lock.json",
    "pnpm-lock.json",
}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".bmp",
    ".ico",
    ".icns",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".m4a",
    ".mov",
    ".avi",
    ".wav",
    ".ogg",
    ".webm",
    ".pyc",
    ".pyo",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".o",
    ".a",
    ".class",
    ".jar",
    ".war",
    ".wasm",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".bin",
    ".dat",
    ".dmg",
    ".pkg",
    ".deb",
    ".rpm",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private key header",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "GitHub personal access token",
        re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "GitHub OAuth token",
        re.compile(r"(?<![A-Za-z0-9_])gho_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "Anthropic API key",
        re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    (
        "OpenAI API key",
        re.compile(r"(?<![A-Za-z0-9_-])sk-proj-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    (
        "Slack token",
        re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])"),
    ),
    (
        "AWS access key ID",
        re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
    ),
]

SYNTHETIC_MARKERS = (
    "example",
    "dummy",
    "fake",
    "test",
    "placeholder",
)

SEQUENTIAL_MARKERS = (
    "abcdef",
    "012345",
    "123456",
    "987654",
)

REPEATED_CHAR_RE = re.compile(r"(.)\1{5,}")
BASH_LINE_RE = re.compile(r":\s*line\s+(\d+):\s*(.+)")
NODE_LINE_RE = re.compile(r":(\d+)\s*$")


def should_skip_name(name: str) -> bool:
    return fnmatch.fnmatch(name, "*.bak-*")


def discover_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not should_skip_name(d)
        )
        base = Path(dirpath)
        for filename in sorted(filenames):
            if should_skip_name(filename):
                continue
            path = base / filename
            if path.is_symlink():
                continue
            files.append(path)
    return files


def should_skip_json(rel_parts: tuple[str, ...], name_lower: str) -> bool:
    if name_lower in SKIP_JSON_NAMES:
        return True
    if fnmatch.fnmatch(name_lower, "tsconfig*.json"):
        return True
    if fnmatch.fnmatch(name_lower, "jsconfig*.json"):
        return True
    if ".vscode" in rel_parts[:-1]:
        return True
    return False


def is_test_fixture_path(rel_parts: tuple[str, ...]) -> bool:
    return any(part in {"tests", "__tests__"} for part in rel_parts[:-1])


def is_synthetic_secret(label: str, matched: str, line: str) -> bool:
    lower_val = matched.lower()
    if any(marker in lower_val for marker in SYNTHETIC_MARKERS):
        return True
    if any(seq in lower_val for seq in SEQUENTIAL_MARKERS):
        return True
    if REPEATED_CHAR_RE.search(lower_val):
        return True
    if label == "private key header" and any(
        marker in line.lower() for marker in SYNTHETIC_MARKERS
    ):
        return True
    return False


def check_python(path: Path, rel: str, tmpdir: str, errors: list[str]) -> None:
    cfile = os.path.join(tmpdir, "check.pyc")
    try:
        py_compile.compile(str(path), cfile=cfile, dfile=rel, doraise=True)
    except py_compile.PyCompileError as exc:
        exc_val = exc.exc_value
        lineno = getattr(exc_val, "lineno", None) or 1
        msg = getattr(exc_val, "msg", None) or str(exc_val) or str(exc)
        errors.append(f"{rel}:{lineno}: python syntax error: {msg}")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{rel}:1: python compile error: {exc}")


def check_json(path: Path, rel: str, errors: list[str]) -> None:
    try:
        text = path.read_text(encoding="utf-8-sig")
        json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"{rel}:{exc.lineno}: json syntax error: {exc.msg}")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{rel}:1: json read error: {exc}")


def check_xml(path: Path, rel: str, errors: list[str]) -> None:
    try:
        ET.parse(path)
    except ET.ParseError as exc:
        lineno = exc.position[0] if getattr(exc, "position", None) else 1
        errors.append(f"{rel}:{lineno}: xml syntax error: {exc}")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{rel}:1: xml read error: {exc}")


def check_shell(path: Path, rel: str, bash_bin: str, errors: list[str]) -> None:
    proc = subprocess.run(
        [bash_bin, "-n", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return
    stderr_lines = [line.strip() for line in proc.stderr.splitlines() if line.strip()]
    lineno = 1
    reason = stderr_lines[0] if stderr_lines else f"exit code {proc.returncode}"
    for line in stderr_lines:
        match = BASH_LINE_RE.search(line)
        if match:
            lineno = int(match.group(1))
            reason = match.group(2).strip()
            break
    errors.append(f"{rel}:{lineno}: shell syntax error: {reason}")


def check_js(path: Path, rel: str, node_bin: str, errors: list[str]) -> None:
    proc = subprocess.run(
        [node_bin, "--check", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return
    stderr_lines = [line.strip() for line in proc.stderr.splitlines() if line.strip()]
    lineno = 1
    reason = f"exit code {proc.returncode}"
    for line in stderr_lines:
        if lineno == 1:
            line_match = NODE_LINE_RE.search(line)
            if line_match:
                lineno = int(line_match.group(1))
                continue
        if "SyntaxError:" in line or "Error:" in line:
            reason = line
            break
    else:
        if stderr_lines:
            reason = stderr_lines[-1]
    errors.append(f"{rel}:{lineno}: js syntax error: {reason}")


def scan_secrets(
    path: Path,
    rel: str,
    rel_parts: tuple[str, ...],
    size: int,
    errors: list[str],
) -> bool:
    if size > MAX_FILE_BYTES or path.suffix.lower() in BINARY_EXTENSIONS:
        return False
    try:
        raw = path.read_bytes()
    except OSError:
        return False
    if b"\x00" in raw:
        return False

    in_tests = is_test_fixture_path(rel_parts)
    text = raw.decode("utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                if in_tests and is_synthetic_secret(label, match.group(0), line):
                    continue
                errors.append(f"{rel}:{lineno}: potential secret ({label})")
                break
    return True


def main(argv: list[str]) -> int:
    root = Path(argv[1]).resolve() if len(argv) > 1 else Path.cwd().resolve()
    bash_bin = shutil.which("bash")
    node_bin = shutil.which("node")

    counts = {
        "py": 0,
        "json": 0,
        "xml": 0,
        "sh": 0,
        "js": 0,
        "secrets": 0,
    }
    errors: list[str] = []

    files = discover_files(root)

    with tempfile.TemporaryDirectory(prefix="ci_guardrails_") as tmpdir:
        for path in files:
            rel_path = path.relative_to(root)
            rel = rel_path.as_posix()
            rel_parts = rel_path.parts
            name_lower = path.name.lower()
            suffix = path.suffix.lower()

            try:
                size = path.stat().st_size
            except OSError:
                continue

            if suffix == ".py":
                counts["py"] += 1
                check_python(path, rel, tmpdir, errors)
            elif suffix == ".json" and not should_skip_json(rel_parts, name_lower):
                counts["json"] += 1
                check_json(path, rel, errors)
            elif suffix == ".xml":
                counts["xml"] += 1
                check_xml(path, rel, errors)
            elif suffix == ".sh" and bash_bin:
                counts["sh"] += 1
                check_shell(path, rel, bash_bin, errors)
            elif (
                suffix in {".js", ".mjs"}
                and node_bin
                and not name_lower.endswith(".min.js")
                and size <= MAX_FILE_BYTES
            ):
                counts["js"] += 1
                check_js(path, rel, node_bin, errors)

            if scan_secrets(path, rel, rel_parts, size, errors):
                counts["secrets"] += 1

    for err in errors:
        print(err)

    status = "FAIL" if errors else "PASS"
    print(
        f"{status}: checked "
        f"py={counts['py']} json={counts['json']} xml={counts['xml']} "
        f"sh={counts['sh']} js={counts['js']} secrets={counts['secrets']} "
        f"({len(errors)} error{'s' if len(errors) != 1 else ''})"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
