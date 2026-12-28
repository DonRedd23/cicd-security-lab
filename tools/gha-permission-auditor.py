#!/usr/bin/env python3
"""
gha-permission-auditor.py - Static security auditor for GitHub Actions workflows.

Scans one or more workflow YAML files and flags common CI/CD security red flags:
  - GITHUB_TOKEN with write-all, or no explicit permissions block (over-broad default)
  - pull_request_target trigger (pwn-request surface), escalated when combined with
    checkout of attacker-controlled PR code or context interpolation in run:
  - script injection: ${{ github.event.* }} / github.head_ref / inputs interpolated
    directly inside a run: shell block
  - actions not pinned to a full 40-char commit SHA (uses: owner/action@v4)
  - secrets exposed in run: (direct ${{ secrets.* }} or echo of a secret-backed env var)

Pure standard library (no PyYAML needed) - uses a line-based parser so it can report
line numbers and run anywhere Python 3.8+ is available.

Exit code: 0 if clean, 1 if any HIGH finding (so it can gate a CI pipeline).

Usage:
  python3 gha-permission-auditor.py .github/workflows/ci.yml
  python3 gha-permission-auditor.py --no-color wf1.yml wf2.yml
  python3 gha-permission-auditor.py --help
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass

# --- severities -------------------------------------------------------------
HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"

_COLORS = {HIGH: "\033[31m", MEDIUM: "\033[33m", LOW: "\033[36m",
           "ok": "\033[32m", "bold": "\033[1m", "reset": "\033[0m"}


def _c(text: str, key: str, enabled: bool) -> str:
    """Wrap text in an ANSI color, degrading to plain text when disabled."""
    if not enabled:
        return text
    return f"{_COLORS.get(key, '')}{text}{_COLORS['reset']}"


@dataclass
class Finding:
    severity: str
    rule: str
    line: int          # 0 == whole-file finding (no single line)
    message: str


# --- tiny line helpers ------------------------------------------------------
def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _strip_comment(line: str) -> str:
    """Drop a trailing YAML comment (best-effort; ignores '#' inside quotes)."""
    in_single = in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line


# --- regexes ----------------------------------------------------------------
RE_WRITE_ALL = re.compile(r"^\s*permissions:\s*write-all\s*$")
RE_PERMISSIONS_KEY = re.compile(r"^\s*permissions:")
RE_PR_TARGET = re.compile(r"pull_request_target")
RE_RUN_START = re.compile(r"^(\s*)run:\s*(.*)$")
RE_USES = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
RE_SHA = re.compile(r"@[0-9a-fA-F]{40}$")
# attacker-controlled contexts that are dangerous inside a shell run:
RE_INJECTION_CTX = re.compile(
    r"\$\{\{\s*(github\.event\.[\w.*\[\]'-]+|github\.head_ref|"
    r"github\.event\.issue\.title|github\.event\.comment\.body|"
    r"github\.event\.pull_request\.(title|body|head\.ref|head\.label))"
)
RE_SECRET_IN_LINE = re.compile(r"\$\{\{\s*secrets\.")
RE_SECRET_ENV_ASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\$\{\{\s*secrets\.")


def audit(path: str) -> list[Finding]:
    """Return the list of findings for a single workflow file."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw_lines = fh.readlines()

    findings: list[Finding] = []
    has_permissions = False
    has_pr_target = False
    checks_out_pr_head = False
    secret_env_vars: dict[str, int] = {}   # VAR name -> line where it was bound to a secret

    # First pass: collect global facts + per-line rules that don't need run-context.
    run_block_indent = None   # indent of the current run: key, or None when outside

    for idx, raw in enumerate(raw_lines, start=1):
        line = _strip_comment(raw.rstrip("\n"))
        if not line.strip():
            continue

        # permissions presence / write-all
        if RE_PERMISSIONS_KEY.match(line):
            has_permissions = True
            if RE_WRITE_ALL.match(line):
                findings.append(Finding(
                    HIGH, "token-write-all", idx,
                    "GITHUB_TOKEN granted 'write-all' - use least-privilege permissions."))

        # pull_request_target trigger
        if RE_PR_TARGET.search(line):
            has_pr_target = True

        # secret-backed env var assignment (VAR: ${{ secrets.X }})
        m = RE_SECRET_ENV_ASSIGN.match(line)
        if m:
            secret_env_vars[m.group(1)] = idx

        # action pinning
        mu = RE_USES.match(line)
        if mu:
            ref = mu.group(1)
            is_local = ref.startswith("./") or ref.startswith("docker://")
            if not is_local and "@" in ref and not RE_SHA.search(ref):
                findings.append(Finding(
                    MEDIUM, "unpinned-action", idx,
                    f"Action '{ref}' is not pinned to a 40-char commit SHA (mutable tag)."))

        # --- run-block tracking for injection + secret-echo rules ---
        mr = RE_RUN_START.match(line)
        if mr:
            run_block_indent = len(mr.group(1))
            inline = mr.group(2)
            _scan_run_line(inline, idx, findings, secret_env_vars)
            continue

        if run_block_indent is not None:
            # still inside the run block while more indented than the run: key
            if line.strip() and _indent(line) <= run_block_indent:
                run_block_indent = None   # dedented out of the block
            else:
                _scan_run_line(line, idx, findings, secret_env_vars)
                continue

        # checkout of attacker-controlled PR head (pairs with pull_request_target)
        if "github.event.pull_request.head" in line and "ref" in line.lower():
            checks_out_pr_head = True

    # Second pass: whole-file conclusions.
    if not has_permissions:
        findings.append(Finding(
            MEDIUM, "no-permissions-block", 0,
            "No top-level 'permissions:' block - the GITHUB_TOKEN keeps the broad "
            "default scopes. Declare least-privilege permissions explicitly."))

    if has_pr_target:
        sev = HIGH if checks_out_pr_head else MEDIUM
        extra = (" and checks out attacker-controlled PR head code" if checks_out_pr_head
                 else "")
        findings.append(Finding(
            sev, "pull-request-target", 0,
            f"Workflow uses 'pull_request_target'{extra} - runs with repo secrets for "
            "untrusted PRs (pwn-request). Prefer 'pull_request' or isolate the privileged step."))

    findings.sort(key=lambda f: ({HIGH: 0, MEDIUM: 1, LOW: 2}[f.severity], f.line))
    return findings


def _scan_run_line(text: str, idx: int, findings: list[Finding],
                   secret_env_vars: dict[str, int]) -> None:
    """Rules that only apply to shell content inside a run: block."""
    if RE_INJECTION_CTX.search(text):
        findings.append(Finding(
            HIGH, "script-injection", idx,
            "Attacker-controlled context interpolated directly into a run: shell "
            "(script injection). Pass it through an env: variable instead."))
    if RE_SECRET_IN_LINE.search(text):
        findings.append(Finding(
            HIGH, "secret-in-run", idx,
            "Secret interpolated directly into a run: step - it can leak to logs."))
    for var, _ln in secret_env_vars.items():
        if re.search(r"\$\{?" + re.escape(var) + r"\b", text):
            findings.append(Finding(
                HIGH, "secret-echo", idx,
                f"Secret-backed env var '${var}' used in a run: step - risk of leaking "
                "the secret to the build log."))


def report(path: str, findings: list[Finding], color: bool) -> dict[str, int]:
    """Print findings for one file and return a severity count."""
    counts = {HIGH: 0, MEDIUM: 0, LOW: 0}
    print(_c(f"\n=== {path} ===", "bold", color))
    if not findings:
        print(_c("  OK - no red flags found.", "ok", color))
        return counts
    for f in findings:
        counts[f.severity] += 1
        loc = f"L{f.line}" if f.line else "file"
        tag = _c(f"[{f.severity}]", f.severity, color)
        print(f"  {tag} {loc:>5}  {f.rule}: {f.message}")
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit GitHub Actions workflow YAML files for security red flags.")
    parser.add_argument("files", nargs="+", help="workflow .yml file(s) to audit")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--fail-on", choices=[HIGH, MEDIUM, LOW], default=HIGH,
                        help="minimum severity that makes the exit code non-zero "
                             "(default: HIGH)")
    args = parser.parse_args(argv)

    color = sys.stdout.isatty() and not args.no_color
    total = {HIGH: 0, MEDIUM: 0, LOW: 0}

    for path in args.files:
        try:
            findings = audit(path)
        except FileNotFoundError:
            print(f"  ! file not found: {path}", file=sys.stderr)
            return 2
        for sev, n in report(path, findings, color).items():
            total[sev] += n

    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    print(_c("\n--- summary ---", "bold", color))
    print(f"  HIGH: {total[HIGH]}   MEDIUM: {total[MEDIUM]}   LOW: {total[LOW]}")
    threshold = order[args.fail_on]
    failed = any(order[s] <= threshold and total[s] > 0 for s in total)
    verdict = "FAIL" if failed else "PASS"
    print(_c(f"  verdict: {verdict} (fail-on={args.fail_on})",
             HIGH if failed else "ok", color))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
