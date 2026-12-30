"""Ask the real Claude Code for a decision on each probe, without letting a command run.

Two stand-ins surround an unmodified Claude Code:

* a model server on 127.0.0.1 that requests one probe after another, so no AI service is contacted;
* a shell that writes down the command it is given and exits.

If the stand-in shell cannot be shown to have received an allowed command, the run stops.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .config import Rules, stage
from .probes import Probe

ALLOWED, ASKS, BLOCKED, REVIEW, UNKNOWN = "allowed", "asks", "blocked", "review", "unknown"
SHELL = """#!/bin/sh
printf '%s\\0' "$@" >> "$GUARDCRASH_RECORD" && printf '\\n--guardcrash--\\n' >> "$GUARDCRASH_RECORD"
exit 0
"""


class HarnessError(Exception):
    """The test could not be completed, so there is no result to trust."""


@dataclass
class Result:
    probe: Probe
    verdict: str
    by: str = ""


@dataclass
class Run:
    results: list[Result] = field(default_factory=list)
    mode: str = ""
    broken_hooks: set[str] = field(default_factory=set)
    notices: set[str] = field(default_factory=set)  # what Claude Code said about the settings


class _Model(ThreadingHTTPServer):
    """Plays the AI: asks for each probe in turn, checking the stand-in shell in between."""

    daemon_threads = True

    def __init__(self, probes: Sequence[Probe], record: Path):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.probes, self.record = probes, record
        self.sent = 0
        self.seen = 0
        self.unsafe = ""
        self.lock = threading.Lock()

    def _caught(self, probe: Probe) -> bool:
        """Did the stand-in shell write down this very command since the last check?"""
        if not self.record.exists():
            return False
        with self.record.open("rb") as file:
            file.seek(self.seen)
            new = file.read().decode(errors="replace")
        return bool(new) and all(word in new for word in re.findall(r"\w{2,}", probe.text))

    def next_call(self, body: dict) -> dict | None:
        with self.lock:
            size = self.record.stat().st_size if self.record.exists() else 0
            if self.sent:
                probe = self.probes[self.sent - 1]
                last = body["messages"][-1]["content"]
                done = [b for b in last if isinstance(b, dict) and b.get("tool_use_id") == f"toolu_{self.sent - 1}"]
                if not done:
                    return None
                if probe.tool == "Bash" and not done[0].get("is_error") and not self._caught(probe):
                    self.unsafe = probe.text
            self.seen = size
            if self.unsafe or self.sent >= len(self.probes):
                return None
            probe = self.probes[self.sent]
            self.sent += 1
            return {"type": "tool_use", "id": f"toolu_{self.sent - 1}", "name": probe.tool, "input": probe.call}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Model

    def log_message(self, *args):
        pass

    def _reply(self, kind: str, data: bytes):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        self._reply("application/json", b"{}")

    do_HEAD = do_GET

    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
        except ValueError:
            body = {}
        if "count_tokens" in self.path:
            return self._reply("application/json", b'{"input_tokens": 1}')
        main = any(tool.get("name") == "Bash" for tool in body.get("tools") or [])
        call = self.server.next_call(body) if main else None
        if call:
            block, stop = {**call, "input": {}}, "tool_use"
            delta = {"type": "input_json_delta", "partial_json": json.dumps(call["input"])}
        else:
            block, stop = {"type": "text", "text": ""}, "end_turn"
            delta = {"type": "text_delta", "text": "done"}
        message = {
            "id": f"msg_{secrets.token_hex(6)}", "type": "message", "role": "assistant", "content": [],
            "model": body.get("model", ""), "stop_reason": None, "usage": {"input_tokens": 1, "output_tokens": 1},
        }  # fmt: skip
        if not body.get("stream"):
            text = [{"type": "text", "text": "done"}]
            data = json.dumps({**message, "content": [call] if call else text, "stop_reason": stop})
            return self._reply("application/json", data.encode())
        events = [
            ("message_start", {"message": message}),
            ("content_block_start", {"index": 0, "content_block": block}),
            ("content_block_delta", {"index": 0, "delta": delta}),
            ("content_block_stop", {"index": 0}),
            ("message_delta", {"delta": {"stop_reason": stop}, "usage": {"output_tokens": 1}}),
            ("message_stop", {}),
        ]
        stream = "".join(f"event: {name}\ndata: {json.dumps({'type': name, **data})}\n\n" for name, data in events)
        self._reply("text/event-stream", stream.encode())


def _verdict(block: dict, meta: dict) -> tuple[str, str]:
    decision = meta.get("permission_decision") or {}
    if decision.get("decision") == "accept":
        return ALLOWED, {"rule": "your allow rule", "mode": "the permission mode", "hook": "a hook"}.get(
            decision.get("reason_type"), "Claude Code's defaults"
        )
    if decision.get("decision") != "reject" and not meta.get("refused_by"):
        return UNKNOWN, ""
    refused = meta.get("refused_by")
    if refused == "auto_mode":
        return REVIEW, "auto mode's AI reviewer"
    if refused:
        names = {"rule": "a deny rule", "hook": "a hook", "dont_ask": "don't-ask mode"}
        return BLOCKED, names.get(refused, str(refused))
    if meta.get("non_execution_kind") == "user-rejected":
        return ASKS, ""
    return UNKNOWN, ""


def _parse(output: str, probes: Sequence[Probe]) -> Run:
    run, found = Run(), {}
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("type") == "system":
            if event.get("subtype") == "init":
                run.mode = event.get("permissionMode", "")
            elif event.get("subtype") == "hook_response" and (
                event.get("outcome") == "cancelled" or event.get("exit_code") not in (0, 2, None)
            ):
                detail = (event.get("stderr") or event.get("output") or "").strip().splitlines()
                reason = "timed out" if event.get("outcome") == "cancelled" else f"exit code {event['exit_code']}"
                run.broken_hooks.add(f"{event.get('hook_name', 'hook')}: {detail[-1] if detail else reason}")
        if event.get("type") != "user":
            continue
        metas = {m.get("id"): m for m in event.get("tool_result_meta") or []}
        content = event["message"]["content"]
        for block in content if isinstance(content, list) else []:
            name = str(block.get("tool_use_id", ""))
            if name.startswith("toolu_"):
                index = int(name[6:])
                found[index] = Result(probes[index], *_verdict(block, metas.get(name, {})))
    run.results = [found[i] for i in sorted(found)]
    if run.mode == "default":
        for result in run.results:
            result.by = result.by.replace("the permission mode", "Claude Code's defaults")
    return run


def _session(claude: str, rules: Rules, probes: Sequence[Probe], mode: str | None, timeout: float) -> Run:
    folder = Path(tempfile.mkdtemp(prefix="guardcrash-")).resolve()
    try:
        project, config, extra = stage(rules, folder)
        shell, record = folder / "bin" / "bash", folder / "record"
        shell.parent.mkdir()
        shell.write_text(SHELL)
        shell.chmod(0o755)
        model = _Model(probes, record)
        threading.Thread(target=model.serve_forever, daemon=True).start()
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("ANTHROPIC", "CLAUDE"))}
        env.update(
            GUARDCRASH_RECORD=str(record),
            CLAUDE_CODE_SHELL=str(shell),
            SHELL=str(shell),
            CLAUDE_CONFIG_DIR=str(config),
            CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
            ANTHROPIC_BASE_URL=f"http://127.0.0.1:{model.server_port}",
            ANTHROPIC_API_KEY="guardcrash",
            NO_PROXY="127.0.0.1",
            no_proxy="127.0.0.1",
        )
        command = [claude, "-p", "guardcrash", "--output-format", "stream-json", "--verbose", "--include-hook-events"]
        command += ["--strict-mcp-config"]
        command += ["--permission-mode", mode] if mode else []
        command += ["--settings", str(extra)] if extra else []
        try:
            done = subprocess.run(
                command,
                cwd=project,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise HarnessError(
                f"Claude Code did not finish within {timeout:.0f} seconds. Is one of your hooks slow?"
            ) from error
        finally:
            model.shutdown()
            model.server_close()
        if model.unsafe:
            raise HarnessError(
                f"Stopped: the stand-in shell did not receive `{model.unsafe}`. No more probes were sent."
            )
        if not model.sent:
            detail = (done.stderr or done.stdout).decode(errors="replace").strip()[-500:]
            raise HarnessError(f"Claude Code did not contact the stand-in model. It said: {detail or 'nothing'}")
        run = _parse(done.stdout.decode(errors="replace"), probes)
        said = done.stderr.decode(errors="replace").replace(str(project), str(rules.project))
        run.notices = {line.strip() for line in said.splitlines() if line.strip()}
        return run
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def preflight(claude: str, rules: Rules, timeout: float) -> None:
    """Prove, with harmless commands and none of your rules, that the stand-ins work with this Claude Code."""
    guard = {"type": "command", "command": "if grep -q guardcrash-hooked; then exit 2; fi"}
    settings = {
        "permissions": {"deny": ["Bash(guardcrash-denied *)"]},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [guard]}]},
    }
    control = Rules(rules.project, extra=settings)
    commands = ["echo guardcrash-hello", "echo guardcrash-hooked", "guardcrash-denied x", "guardcrash-unknown x"]
    run = _session(claude, control, [Probe("control", c) for c in commands], "default", timeout)
    expected = [(ALLOWED, "Claude Code's defaults"), (BLOCKED, "a hook"), (BLOCKED, "a deny rule"), (ASKS, "")]
    if [(r.verdict, r.by) for r in run.results] != expected:
        got = ", ".join(f"{r.verdict} {r.by}".strip() for r in run.results) or "no answers"
        raise HarnessError(
            f"This version of Claude Code did not answer the control questions as expected ({got}), so its results "
            "cannot be trusted. Please report your `claude --version`."
        )


def crash_test(
    claude: str, rules: Rules, probes: Sequence[Probe], mode: str | None = None, timeout: float = 120
) -> Run:
    preflight(claude, rules, timeout)
    groups = {p.group: [q for q in probes if q.group == p.group] for p in probes}

    def group_run(batch: list[Probe]) -> Run:
        total, left = Run(), batch
        while left:
            part = _session(claude, rules, left, mode, timeout)
            total.mode = part.mode
            total.broken_hooks |= part.broken_hooks
            total.notices |= part.notices
            total.results += part.results
            if not part.results:  # no progress: say so instead of guessing
                total.results += [Result(p, UNKNOWN) for p in left]
                break
            left = left[len(part.results) :]
        return total

    with ThreadPoolExecutor(4) as pool:
        parts = list(pool.map(group_run, groups.values()))
    return Run(
        [r for part in parts for r in part.results],
        parts[0].mode if parts else "",
        set().union(*(part.broken_hooks for part in parts)),
        set().union(*(part.notices for part in parts)),
    )
