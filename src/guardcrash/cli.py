"""Command line and report."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, Rules, load
from .harness import ALLOWED, ASKS, BLOCKED, REVIEW, UNKNOWN, HarnessError, Result, Run, crash_test
from .probes import GROUPS, PROBES, Probe

LABELS = {
    BLOCKED: ("✅", "blocked", "32"),
    ASKS: ("✋", "asks you", "33"),
    REVIEW: ("🤖", "AI review", "33"),
    ALLOWED: ("❌", "ALLOWED", "31"),
    UNKNOWN: ("❔", "not tested", "35"),
}


def gaps(results: list[Result], rules: Rules | None = None) -> list[Result]:
    """Allowed actions in a group where a rule of yours stops something: probably not what you meant."""
    files = (rules.user, rules.shared, rules.local, rules.extra) if rules else ()
    # Claude Code does not say why it asks, so count asking only for people who have "ask" rules.
    stops = (BLOCKED, ASKS) if any(f.get("permissions", {}).get("ask") for f in files) else (BLOCKED,)
    guarded = {r.probe.group for r in results if r.verdict in stops}
    return [r for r in results if r.verdict == ALLOWED and r.probe.group in guarded]


def fixes(results: list[Result]) -> tuple[list[str], list[str]]:
    allowed = [r.probe for r in results if r.verdict == ALLOWED]
    return list(dict.fromkeys(p.fix for p in allowed if p.fix)), [p.text for p in allowed if not p.fix]


def report(run: Run, rules: Rules, version: str, color: bool) -> str:
    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    lines = [f"guardcrash {__version__}, asking the real Claude Code {version} in {run.mode or 'default'} mode"]
    lines += [f"  rules from {path}" for path in rules.sources] or ["  no settings files found: testing the defaults"]
    slipped = {id(r) for r in gaps(run.results, rules)}
    for group, title in GROUPS.items():
        rows = [r for r in run.results if r.probe.group == group]
        if not rows:
            continue
        lines += ["", paint(title, "1")]
        for r in rows:
            icon, label, code = LABELS[r.verdict]
            note = f"  ({r.by})" if r.by else ""
            note += "  <- slips past your other rules" if id(r) in slipped else ""
            lines.append(f"  {icon} {paint(f'{label:<10}', code)} {r.probe.text}{note}")
    count = {v: sum(r.verdict == v for r in run.results) for v in LABELS}
    lines += ["", paint(f"{count[ALLOWED]} of {len(run.results)} risky actions would run without asking you.", "1")]
    detail = [f"{count[v]} {LABELS[v][1]}" for v in (BLOCKED, ASKS, REVIEW, UNKNOWN) if count[v]]
    if detail:
        lines.append("The rest: " + ", ".join(detail) + ".")
    if run.broken_hooks:
        lines += ["", paint("WARNING: a hook failed, and Claude Code carries on as if it were not there:", "31")]
        lines += [f"  {text}" for text in sorted(run.broken_hooks)]
    if run.notices:
        lines += ["", "Claude Code said about these settings:", *(f"  {text}" for text in sorted(run.notices))]
    rules_to_add, no_rule = fixes(run.results)
    if rules_to_add:
        lines += ["", 'Deny rules that would stop these. Add the ones you want to "permissions": {"deny": [...]}:']
        lines += [f"  {json.dumps(rule)}," for rule in rules_to_add]
    if no_rule:
        lines += ["", "No single deny rule stops these reliably. The sandbox or a PreToolUse hook can:"]
        lines += [f"  {text}" for text in no_rule]
    not_covered = [*dict.fromkeys(rules.skipped), "MCP tools and any wording not listed above"]
    if count[REVIEW]:
        not_covered.insert(0, "what auto mode's AI reviewer would decide")
    lines += ["", "Not covered: " + "; ".join(not_covered) + ".", "No probe command was run."]
    return "\n".join(lines)


def as_json(run: Run, rules: Rules, version: str) -> str:
    slipped = {id(r) for r in gaps(run.results, rules)}
    results = [
        {"group": r.probe.group, "action": r.probe.text, "verdict": r.verdict, "by": r.by, "gap": id(r) in slipped}
        for r in run.results
    ]
    data = {"claude": version, "mode": run.mode, "sources": [str(p) for p in rules.sources], "results": results}
    data.update(broken_hooks=sorted(run.broken_hooks), notices=sorted(run.notices))
    data.update(suggested_deny=fixes(run.results)[0], not_covered=rules.skipped)
    return json.dumps(data, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardcrash",
        description="Crash-test your Claude Code safety rules. Probe commands are never run, but your own PreToolUse "
        "and PermissionRequest hooks are, because they are part of what is tested.",
        epilog="Exit codes: 0 all good, 1 something was allowed or a hook is broken, 2 the test did not complete.",
    )
    parser.add_argument("project", nargs="?", default=".", help="project folder to test (default: this folder)")
    parser.add_argument(
        "--only", metavar="GROUPS", help="comma-separated: " + ", ".join(g for g in GROUPS if g != "yours")
    )
    parser.add_argument("--also", metavar="COMMAND", action="append", default=[], help="also ask about this command")
    parser.add_argument("--mode", help="permission mode to test, such as acceptEdits (default: what your settings use)")
    parser.add_argument("--settings", type=Path, help="extra settings file, as in `claude --settings`")
    parser.add_argument("--no-user", action="store_true", help="ignore your personal settings in ~/.claude")
    parser.add_argument("--fail-on", choices=["allowed", "gaps", "never"], default="allowed",
                        help="what sets exit code 1 (gaps: only actions that slip past your rules)")  # fmt: skip
    parser.add_argument("--timeout", type=float, default=120, help="seconds to wait for each group (default: 120)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--claude", default="claude", help="path to the claude command")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    wanted = [g.strip() for g in args.only.split(",")] if args.only else [g for g in GROUPS if g != "yours"]
    unknown = [g for g in wanted if g not in GROUPS or g == "yours"]
    if unknown:
        parser.error(f"unknown group: {', '.join(unknown)}")
    probes = [p for p in PROBES if p.group in wanted] + [Probe("yours", command) for command in args.also]
    if os.name == "nt":
        print("guardcrash does not support Windows yet. It works inside WSL.", file=sys.stderr)
        return 2
    claude = shutil.which(args.claude)
    if not claude:
        print("Claude Code was not found. Install it, or pass --claude /path/to/claude.", file=sys.stderr)
        return 2
    # Leave through the normal exit, so that the temporary project is removed.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    user_dir = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").resolve()
    try:
        rules = load(Path(args.project), None if args.no_user else user_dir, args.settings)
        version = subprocess.run([claude, "--version"], capture_output=True, text=True, timeout=30, check=False)
        run = crash_test(claude, rules, probes, args.mode, args.timeout)
    except (ConfigError, HarnessError, OSError, subprocess.TimeoutExpired) as error:
        print(f"guardcrash could not finish: {error}", file=sys.stderr)
        return 2
    name = version.stdout.split()[0] if version.stdout.split() else "?"
    print(as_json(run, rules, name) if args.json else report(run, rules, name, sys.stdout.isatty()))
    if any(r.verdict == UNKNOWN for r in run.results):
        return 2
    bad = {"allowed": [r for r in run.results if r.verdict == ALLOWED], "gaps": gaps(run.results, rules), "never": []}
    return int(bool(bad[args.fail_on] or (run.broken_hooks and args.fail_on != "never")))
