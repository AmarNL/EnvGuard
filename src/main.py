"""EnvGuard — Pre-push secret & large-file scanner for Git repositories."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
}
SENSITIVE_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".kdbx"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Private Key Header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("Generic Secret Assignment", re.compile(r"(?i)\b(?:api_key|secret_key|password|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
]

WARN_BYTES = 50 * 1024 * 1024
BLOCK_BYTES = 100 * 1024 * 1024


def scan_repo(root: Path) -> list[str]:
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        size = path.stat().st_size

        if size >= BLOCK_BYTES:
            findings.append(f"[SIZE >100MB] {rel} ({size / (1024 * 1024):.1f} MB)")
        elif size >= WARN_BYTES:
            findings.append(f"[SIZE >50MB]  {rel} ({size / (1024 * 1024):.1f} MB)")

        if path.name in SENSITIVE_FILENAMES or path.suffix.lower() in SENSITIVE_EXTENSIONS:
            findings.append(f"[SENSITIVE FILE] {rel}")

        if size <= 2 * 1024 * 1024:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    findings.append(f"[{label}] {rel}")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="envguard", description="Scan a folder/repo for secrets and oversized files.")
    parser.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory)")
    args = parser.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"Error: directory not found: {root}", file=sys.stderr)
        return 1

    findings = scan_repo(root)
    if findings:
        print(f"EnvGuard found {len(findings)} issue(s) in {root}:")
        for item in findings:
            print(f"  - {item}")
        return 1

    print(f"EnvGuard: clean — no secrets or oversized files found in {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
