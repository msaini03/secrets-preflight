#!/usr/bin/env python3
"""Offline heuristic source scan: redacted locations, never matched values."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
from dataclasses import dataclass, asdict

MAX_BYTES = 1024 * 1024
MAX_FILES = 20_000
MAX_FINDINGS = 1000
MAX_ENTRIES = 100_000
IGNORED = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv", "vendor", "dist", "build"}
PLACEHOLDERS = {"", "none", "null", "nil", "changeme", "change-me", "replace_me", "your_api_key", "your_token", "your_password", "your_secret", "example", "placeholder", "redacted", "dummy"}
# Bounded rules. Provider prefixes constructed separately to avoid self-triggering
# on rule definitions; no live credential examples.
ASSIGN = re.compile(r"""(?ix)(?<![A-Za-z0-9_])["']?(?:[A-Za-z0-9]+_)*(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|password|private[_-]?key)["']?\s*[:=]\s*(?P<q>["']?)(?P<v>[^"'\s,;#\]\}\)]+)(?P=q)""")
PRIVATE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE" + r" KEY-----")
TOKEN_RULES = (
    ("github-token-shape", re.compile(r"(?<![\w])" + "gh" + r"[pousr]_[A-Za-z0-9]{30,255}(?![A-Za-z0-9])")),
    ("github-fine-grained-shape", re.compile(r"(?<![\w])" + "github_" + r"pat_[A-Za-z0-9_]{30,255}(?![A-Za-z0-9_])")),
    ("aws-access-id-shape", re.compile(r"(?<![A-Z0-9])" + r"(?:AK|AS)IA[A-Z0-9]{16}(?![A-Z0-9])")),
    ("generic-secret-token-shape", re.compile(r"(?<![\w])" + "s" + r"k-(?:proj-|live-)?[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])")),
)


@dataclass(frozen=True)
class Finding:
    location: str
    line: int
    rule: str


class ScanReport:
    def __init__(self):
        self.findings = []
        self.files = 0
        self.skipped = {"directory": 0, "symlink": 0, "binary": 0, "non_regular": 0}
        self.incomplete = []

    def problem(self, location, reason):
        if len(self.incomplete) < 1000:
            self.incomplete.append({"location": location, "reason": reason})

    def add(self, finding):
        if len(self.findings) >= MAX_FINDINGS:
            self.problem(finding.location, "finding-limit")
            return False
        self.findings.append(finding)
        return True

    def result(self):
        return {"status": "incomplete" if self.incomplete else ("findings" if self.findings else "no-rule-matches"),
                "files_scanned": self.files, "skipped": self.skipped, "incomplete": self.incomplete,
                "findings": [asdict(x) for x in self.findings]}


def placeholder(value):
    s = value.strip().lower()
    return (s in PLACEHOLDERS or s.startswith(("your_", "replace_with_", "example_", "placeholder_", "${", "$env:", "$(", "os.getenv(", "process.env.", "os.environ", "getenv(", "env(", "<", "{{"))
            or ("x" * 8 in s and set(s) <= {"x", "-", "_"})
            or bool(re.fullmatch(r"[0*]{8,}", s)))


def scan_bytes(data, location, report):
    if len(data) > MAX_BYTES:
        report.problem(location, "size-limit")
        return
    if b"\x00" in data:
        report.skipped["binary"] += 1
        return
    try:
        content = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        report.skipped["binary"] += 1
        return
    report.files += 1
    for number, line in enumerate(content.splitlines(), 1):
        rules = set()
        if PRIVATE.search(line):
            rules.add("private-key-header")
        for name, regex in TOKEN_RULES:
            if any(not placeholder(match.group(0)) for match in regex.finditer(line)):
                rules.add(name)
        for match in ASSIGN.finditer(line):
            value = match.group("v")
            if len(value) >= 8 and not placeholder(value) and not value.startswith(("$", "{", "[")):
                rules.add("credential-assignment")
        for rule in sorted(rules):
            if not report.add(Finding(location, number, rule)):
                return


def read_regular(path, report, location):
    # The caller controls the root. no-follow on files avoids reading through
    # a direct symlink. This is not a hostile concurrent filesystem sandbox.
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                report.skipped["non_regular"] += 1
                return None
            if st.st_size > MAX_BYTES:
                report.problem(location, "size-limit")
                return None
            with os.fdopen(os.dup(fd), "rb") as f:
                return f.read(MAX_BYTES + 1)
        finally:
            os.close(fd)
    except OSError:
        report.problem(location, "unreadable")
        return None


def scan_tree(root):
    root = Path(root)
    report = ScanReport()
    if root.is_symlink() or not root.is_dir():
        report.problem(".", "root-not-regular-directory")
        return report
    visited = 0
    attempted_files = 0

    def onerror(_):
        report.problem(".", "directory-unreadable")

    for parent, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        parent = Path(parent)
        dirs.sort()
        files.sort()
        kept = []
        for dirname in dirs:
            visited += 1
            p = parent / dirname
            if p.is_symlink():
                report.skipped["symlink"] += 1
            elif dirname in IGNORED:
                report.skipped["directory"] += 1
            else:
                kept.append(dirname)
        dirs[:] = kept
        if visited > MAX_ENTRIES:
            report.problem(".", "entry-limit")
            break
        for name in files:
            visited += 1
            if visited > MAX_ENTRIES:
                report.problem(".", "entry-limit")
                return report
            path = parent / name
            label = path.relative_to(root).as_posix()
            if path.is_symlink():
                report.skipped["symlink"] += 1
                continue
            attempted_files += 1
            if attempted_files > MAX_FILES:
                report.problem(".", "file-limit")
                return report
            data = read_regular(path, report, label)
            if data is not None:
                scan_bytes(data, label, report)
            if len(report.findings) >= MAX_FINDINGS:
                report.problem(".", "finding-limit")
                return report
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    tree = sub.add_parser("tree", help="inspect a local working tree")
    tree.add_argument("root", type=Path)
    stream = sub.add_parser("stdin", help="inspect one explicitly piped blob, e.g. a reviewed git show")
    stream.add_argument("--label", required=True, help="non-sensitive location identifier; reflected in output")
    args = p.parse_args(argv)
    if args.command == "tree":
        report = scan_tree(args.root)
    else:
        report = ScanReport()
        if len(args.label) > 512 or not args.label or any(ord(c) < 32 for c in args.label):
            report.problem("(input)", "invalid-label")
        else:
            scan_bytes(sys.stdin.buffer.read(MAX_BYTES + 1), args.label, report)
    result = report.result()
    print(json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True))
    return 2 if result["status"] == "incomplete" else (1 if result["status"] == "findings" else 0)


if __name__ == "__main__":
    raise SystemExit(main())
