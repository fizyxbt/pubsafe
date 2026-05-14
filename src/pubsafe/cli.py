from __future__ import annotations

import argparse
import fnmatch
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


FORBIDDEN_PATHS = {
    ".env",
    "node_modules",
    "dist",
    "build",
    "coverage",
    "logs",
}

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}

REQUIRED_FILES = {
    ".gitignore",
    "LICENSE",
    "SECURITY.md",
}

REQUIRED_README_SECTIONS = {
    "Privacy",
    "Security",
    "No telemetry",
    "Local-only behavior",
    "What files are generated",
    "Safe usage before running in a real repo",
}

REQUIRED_GITIGNORE_PATTERNS = {
    "node_modules/",
    "dist/",
    "build/",
    "coverage/",
    ".env",
    ".env.*",
    "logs/",
    ".DS_Store",
    ".idea/",
    ".vscode/",
    "*.bak",
    "*.backup",
}

TEXT_FILE_SUFFIXES = {
    ".c",
    ".cfg",
    ".conf",
    ".css",
    ".go",
    ".h",
    ".html",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".jsx",
    ".md",
    ".mjs",
    ".py",
    ".rs",
    ".sh",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
}

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{32,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|token|password|secret)\b\s*[:=]\s*['\"]?[^'\"\s]{12,}"),
]

NETWORK_PATTERNS = [
    re.compile(r"\bfetch\s*\("),
    re.compile(r"\bXMLHttpRequest\b"),
    re.compile(r"\baxios\."),
    re.compile(r"\brequests\."),
    re.compile(r"\burllib\.request\b"),
    re.compile(r"\bhttp\.client\b"),
    re.compile(r"\bhttps?://"),
]

TELEMETRY_PATTERNS = [
    re.compile(r"(?i)\btelemetry\b"),
    re.compile(r"(?i)\banalytics\b"),
    re.compile(r"(?i)\btracking\b"),
    re.compile(r"(?i)\bcrash(?:lytics| reporting|report)\b"),
    re.compile(r"\bSentry\b"),
    re.compile(r"\bPostHog\b"),
    re.compile(r"\bAmplitude\b"),
    re.compile(r"\bSegment\b"),
]


TEMPLATE_GITIGNORE = """node_modules/
dist/
build/
coverage/
.env
.env.*
logs/
*.log
.DS_Store
.idea/
.vscode/
*.bak
*.backup
*~
"""

TEMPLATE_SECURITY = """# Security Policy

## Reporting Security Issues

Please report security issues privately to the maintainers before opening a public issue. If no private contact is listed, create a minimal public issue asking for a security contact without sharing exploit details.

## Do Not Share Secrets

Never share API keys, tokens, passwords, private keys, customer data, private screenshots or repository contents in public issues, pull requests or logs.

## Accidentally Committed Secrets

If a secret is accidentally committed to Git, rotate or revoke it immediately. Removing the value from the latest commit is not enough because it may remain in Git history, forks, caches or local clones.
"""

TEMPLATE_LICENSE = """MIT License

Copyright (c) 2026 contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

TEMPLATE_README = """# Public Repository Safety Notes

## Privacy

This project should not collect user data or include private screenshots, customer data, logs, tokens or credentials.

## Security

Review all files before publishing. Rotate any secret that was ever committed to Git.

## No telemetry

This project should not include analytics, telemetry, tracking or crash reporting unless explicitly documented and user-controlled.

## Local-only behavior

Document whether the project makes network requests. Local-only tools should not send repository content anywhere.

## What files are generated

List every file the tool can generate or modify.

## Safe usage before running in a real repo

Run in a clean working tree, inspect generated files and avoid `--force` unless you intend to replace existing files.
"""


@dataclass(frozen=True)
class Finding:
    severity: str
    path: str
    message: str


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pubsafe", description="Local-only public repository safety auditor")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser("audit", help="audit a repository without modifying files")
    audit_parser.add_argument("path", nargs="?", default=".", help="repository path to audit")

    init_parser = subparsers.add_parser("init", help="generate public repository safety files")
    init_parser.add_argument("path", nargs="?", default=".", help="repository path to initialize")
    init_parser.add_argument("--force", action="store_true", help="overwrite existing generated files")

    args = parser.parse_args(argv)
    root = Path(args.path).expanduser().resolve()

    if args.command == "audit":
        findings = audit(root)
        print_report(findings)
        return 1 if any(item.severity == "error" for item in findings) else 0

    if args.command == "init":
        written = init_repo(root, force=args.force)
        for path in written:
            print(f"wrote {path}")
        if not written:
            print("no files written")
        return 0

    return 2


def audit(root: Path) -> list[Finding]:
    if not root.exists():
        return [Finding("error", str(root), "path does not exist")]
    if not root.is_dir():
        return [Finding("error", str(root), "path is not a directory")]

    findings: list[Finding] = []
    findings.extend(check_required_files(root))
    findings.extend(check_gitignore(root))
    findings.extend(check_readme(root))
    findings.extend(check_paths(root))
    findings.extend(check_file_contents(root))
    return findings


def init_repo(root: Path, force: bool = False) -> list[Path]:
    root.mkdir(parents=True, exist_ok=True)
    targets = {
        ".gitignore": TEMPLATE_GITIGNORE,
        "LICENSE": TEMPLATE_LICENSE,
        "SECURITY.md": TEMPLATE_SECURITY,
        "README_PUBSAFE.md": TEMPLATE_README,
    }
    written: list[Path] = []
    for relative, body in targets.items():
        target = root / relative
        if target.exists() and not force:
            continue
        target.write_text(body, encoding="utf-8")
        written.append(target)
    return written


def check_required_files(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for relative in sorted(REQUIRED_FILES):
        if not (root / relative).exists():
            findings.append(Finding("error", relative, "required public repository file is missing"))
    return findings


def check_gitignore(root: Path) -> list[Finding]:
    path = root / ".gitignore"
    if not path.exists():
        return []
    lines = normalized_lines(path)
    findings: list[Finding] = []
    for pattern in sorted(REQUIRED_GITIGNORE_PATTERNS):
        if pattern not in lines:
            findings.append(Finding("error", ".gitignore", f"missing ignore pattern: {pattern}"))
    return findings


def check_readme(root: Path) -> list[Finding]:
    path = root / "README.md"
    if not path.exists():
        return [Finding("error", "README.md", "README.md is missing")]
    content = path.read_text(encoding="utf-8", errors="replace").lower()
    findings: list[Finding] = []
    for section in sorted(REQUIRED_README_SECTIONS):
        if section.lower() not in content:
            findings.append(Finding("error", "README.md", f"missing README section: {section}"))
    return findings


def check_paths(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in walk_files_and_dirs(root):
        relative = path.relative_to(root).as_posix()
        name = path.name
        if name in FORBIDDEN_PATHS or any(part in FORBIDDEN_PATHS for part in path.relative_to(root).parts):
            findings.append(Finding("error", relative, "forbidden file or generated directory is present"))
        if is_machine_specific_path(relative):
            findings.append(Finding("warning", relative, "machine-specific path appears in repository"))
    return findings


def check_file_contents(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in walk_files(root):
        if not is_text_file(path):
            continue
        relative = path.relative_to(root).as_posix()
        content = path.read_text(encoding="utf-8", errors="replace")
        findings.extend(match_patterns(relative, content, SECRET_PATTERNS, "error", "possible secret"))
        findings.extend(match_patterns(relative, content, NETWORK_PATTERNS, "warning", "possible network request or URL"))
        findings.extend(match_patterns(relative, content, TELEMETRY_PATTERNS, "warning", "possible telemetry or analytics"))
    return findings


def match_patterns(
    relative: str,
    content: str,
    patterns: Iterable[re.Pattern[str]],
    severity: str,
    message: str,
) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        for pattern in patterns:
            if pattern.search(line):
                findings.append(Finding(severity, f"{relative}:{line_number}", message))
                break
    return findings


def print_report(findings: list[Finding]) -> None:
    if not findings:
        print("pubsafe: no findings")
        return
    for finding in findings:
        print(f"{finding.severity}: {finding.path}: {finding.message}")


def walk_files(root: Path) -> Iterable[Path]:
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_DIRS]
        for filename in filenames:
            yield Path(current) / filename


def walk_files_and_dirs(root: Path) -> Iterable[Path]:
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_DIRS]
        for dirname in dirnames:
            yield Path(current) / dirname
        for filename in filenames:
            yield Path(current) / filename


def is_text_file(path: Path) -> bool:
    if path.name in {".gitignore", "LICENSE"} or path.name.startswith(".env"):
        return True
    return path.suffix.lower() in TEXT_FILE_SUFFIXES


def normalized_lines(path: Path) -> set[str]:
    content = path.read_text(encoding="utf-8", errors="replace")
    return {line.strip() for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")}


def is_machine_specific_path(value: str) -> bool:
    patterns = [
        "/Users/*",
        "/home/*",
        "C:\\Users\\*",
    ]
    return any(fnmatch.fnmatch(value, pattern) for pattern in patterns)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
