#!/usr/bin/env python3
"""Lightweight local SAST: secret and dangerous-pattern heuristics."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

# (pattern, severity, category, title)
RULES: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "CRITICAL", "secret", "Possible AWS access key"),
    (re.compile(r"(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "CRITICAL", "secret", "Private key material"),
    (re.compile(r"(?i)(api[_-]?key|secret[_-]?key|password)\s*=\s*['\"][^'\"]{8,}['\"]"), "HIGH", "secret", "Hardcoded credential assignment"),
    (re.compile(r"eval\s*\(\s*[^)]*request"), "HIGH", "injection", "eval() with request-derived input"),
    (re.compile(r"innerHTML\s*=\s*[^;]+"), "MEDIUM", "xss", "DOM innerHTML assignment"),
    (re.compile(r"document\.write\s*\("), "MEDIUM", "xss", "document.write usage"),
    (re.compile(r"\bstrcpy\s*\("), "MEDIUM", "memory", "Unsafe strcpy()"),
    (re.compile(r"\bsprintf\s*\([^)]*%s"), "MEDIUM", "memory", "sprintf with %s (format string risk)"),
    (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("), "HIGH", "injection", "Java Runtime.exec"),
    (re.compile(r"child_process\.(exec|execSync)\s*\([^)]*\+"), "HIGH", "injection", "Shell command built via concatenation"),
]

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "target", "deps", "testdata",
    "test/fixtures", ".audit", "dist", "build", "__pycache__",
}
EXTS = {
    ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".js", ".ts", ".tsx",
    ".java", ".cs", ".py", ".sh", ".yaml", ".yml", ".json", ".toml", ".md",
}
MAX_FILE = 512_000
MAX_FINDINGS = 200


def should_skip(path: Path) -> bool:
    parts = set(path.parts)
    if parts & SKIP_DIRS:
        return True
    if path.suffix.lower() not in EXTS and path.name not in ("Makefile", "Dockerfile"):
        return True
    return False


def scan_repo(root: Path) -> None:
    import subprocess

    rg = "/exec-daemon/rg"
    if Path(rg).is_file():
        combined = "|".join(p.pattern for p, *_ in RULES)
        globs = [arg for e in sorted(EXTS) for arg in ("-g", f"*{e}")]
        skips = [arg for d in sorted(SKIP_DIRS) for arg in ("-g", f"!{d}/**")]
        try:
            proc = subprocess.run(
                [rg, "-n", "--no-heading", "--max-count", "3", *globs, *skips, combined, str(root)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            count = 0
            for line in proc.stdout.splitlines():
                if count >= MAX_FINDINGS:
                    break
                parts = line.split(":", 2)
                if len(parts) < 3:
                    continue
                rel_path, line_no_s, content = parts[0], parts[1], parts[2]
                try:
                    rel = str(Path(rel_path).relative_to(root))
                    line_no = int(line_no_s)
                except (ValueError, ValueError):
                    continue
                for pat, sev, cat, title in RULES:
                    if pat.search(content):
                        rec = {
                            "id": f"pattern-{hash((rel, line_no, title)) & 0xFFFFFFFF:08x}",
                            "severity": sev,
                            "category": cat,
                            "title": title,
                            "location": f"{rel}:{line_no}",
                            "tool": "pattern-scan",
                            "description": f"Heuristic match for `{title}` in source.",
                            "evidence": content.strip()[:240],
                        }
                        print(json.dumps(rec))
                        count += 1
                        break
            return
        except (subprocess.TimeoutExpired, OSError):
            pass

    count = 0
    scanned = 0
    for path in root.rglob("*"):
        if count >= MAX_FINDINGS or scanned > 50_000:
            break
        if not path.is_file() or should_skip(path):
            continue
        scanned += 1
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        for line_no, line in enumerate(text.splitlines(), 1):
            if count >= MAX_FINDINGS:
                break
            for pat, sev, cat, title in RULES:
                if pat.search(line):
                    rec = {
                        "id": f"pattern-{hash((rel, line_no, title)) & 0xFFFFFFFF:08x}",
                        "severity": sev,
                        "category": cat,
                        "title": title,
                        "location": f"{rel}:{line_no}",
                        "tool": "pattern-scan",
                        "description": f"Heuristic match for `{title}` in source.",
                        "evidence": line.strip()[:240],
                    }
                    print(json.dumps(rec))
                    count += 1
                    break


def main() -> None:
    root = Path(sys.argv[1]).resolve()
    if not root.is_dir():
        sys.exit(1)
    scan_repo(root)


if __name__ == "__main__":
    main()
