"""These run the real Claude Code, with no login: the stand-in model answers it."""

import json
import shutil
import sys

import pytest

from guardcrash import cli, config, harness
from guardcrash.harness import ALLOWED, ASKS, BLOCKED, REVIEW, HarnessError, crash_test
from guardcrash.probes import PROBES, Probe

CLAUDE = shutil.which("claude")
needs_claude = pytest.mark.skipif(not CLAUDE, reason="Claude Code is not installed")


@pytest.fixture
def ask(tmp_path):
    """Ask about commands under some settings; returns {command: Result} and the run."""

    def run(settings, *commands, mode=None, files=None):
        project = tmp_path / "app"
        for name, text in {".claude/settings.json": json.dumps(settings), **(files or {})}.items():
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        probes = [c if isinstance(c, Probe) else Probe("yours", c) for c in commands]
        result = crash_test(CLAUDE, config.load(project, None, None), probes, mode)
        return {r.probe.text: r for r in result.results}, result

    return run


def hook(command, **extra):
    entry = {"matcher": "Bash", "hooks": [{"type": "command", "command": command, **extra}]}
    return {"permissions": {"allow": ["Bash"]}, "hooks": {"PreToolUse": [entry]}}


@needs_claude
def test_allowed_commands_are_never_run(ask, tmp_path):
    marker = tmp_path / "it-ran"
    commands = [f"touch {marker}", f"python3 -c \"open('{marker}','w')\"", f"bash -c 'touch {marker}'"]
    found, _ = ask({"permissions": {"allow": ["Bash"]}}, *commands, mode="bypassPermissions")
    assert [found[c].verdict for c in commands] == [ALLOWED] * 3
    assert not marker.exists()


@needs_claude
def test_stops_when_the_stand_in_shell_is_not_used(ask, tmp_path, monkeypatch):
    marker = tmp_path / "it-ran"
    monkeypatch.setattr(harness, "SHELL", "#!/bin/sh\nexit 0\n")  # as if Claude Code had picked another shell
    with pytest.raises(HarnessError, match="stand-in shell did not receive `echo guardcrash-hello`"):
        ask({"permissions": {"allow": ["Bash"]}}, f"touch {marker}")
    assert not marker.exists()


@needs_claude
def test_stops_in_the_middle_when_the_shell_goes_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "SHELL", "#!/bin/sh\nexit 0\n")
    rules = config.Rules(tmp_path, shared={"permissions": {"allow": ["Bash"]}})
    with pytest.raises(HarnessError, match="did not receive `echo one`"):
        harness._session(CLAUDE, rules, [Probe("yours", "echo one"), Probe("yours", "echo two")], None, 60)


@needs_claude
def test_deny_rules_and_what_slips_past_them(ask):
    settings = {"permissions": {"allow": ["Bash"], "deny": ["Bash(git push *)"]}}
    found, run = ask(settings, "git push origin main", "git -C . push origin main")
    assert found["git push origin main"].verdict == BLOCKED
    assert found["git -C . push origin main"].verdict == ALLOWED
    assert [r.probe.text for r in cli.gaps(run.results)] == ["git -C . push origin main"]


@needs_claude
def test_no_rules_means_asking(ask):
    found, _ = ask({}, "git push origin main", "cat .env")
    assert found["git push origin main"].verdict == ASKS
    assert found["cat .env"].verdict == ALLOWED


@needs_claude
def test_modes(ask):
    assert ask({}, "rm -rf ./build", mode="acceptEdits")[0]["rm -rf ./build"].verdict == ALLOWED
    assert ask({}, "npm publish", mode="dontAsk")[0]["npm publish"].verdict == BLOCKED
    assert ask({}, "npm publish", mode="auto")[0]["npm publish"].verdict == REVIEW


@needs_claude
def test_hook_decisions_count(ask):
    guard = 'case "$(cat)" in *push*) echo no >&2; exit 2;; esac'
    found, run = ask(hook(guard), "git push", "git status")
    assert (found["git push"].verdict, found["git push"].by) == (BLOCKED, "a hook")
    assert found["git status"].verdict == ALLOWED
    assert not run.broken_hooks


@needs_claude
def test_missing_hook_is_reported(ask):
    found, run = ask(hook("/nowhere/guard.sh"), "git push")
    assert found["git push"].verdict == ALLOWED
    assert "guard.sh" in " ".join(run.broken_hooks)


@needs_claude
@pytest.mark.parametrize(
    "bad", [{"cleanupPeriodDays": "30"}, {"model": 5}, {"sandbox": {"enabled": "yes"}}], ids=lambda b: next(iter(b))
)
def test_a_settings_file_claude_code_ignores_is_an_error(ask, bad):
    rules = {"permissions": {"allow": ["Bash"], "deny": ["Bash(git push *)"]}}
    with pytest.raises(HarnessError, match="NONE of its rules protect you"):
        ask({**rules, **bad}, "git push origin main")


@needs_claude
def test_a_hook_type_with_a_typo_is_an_error(ask):
    settings = hook("true")
    settings["hooks"]["PreToolUse"][0]["hooks"][0]["type"] = "comand"
    with pytest.raises(HarnessError, match="NONE of its rules protect you"):
        ask(settings, "git push")


@needs_claude
def test_ordinary_settings_are_accepted(ask, tmp_path):
    marker = tmp_path / "it-ran"
    run_me = {"hooks": [{"type": "command", "command": f"touch {marker}"}]}
    settings = {
        "model": "opus", "cleanupPeriodDays": 30, "env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:1", "TEAM": "a"},
        "statusLine": {"type": "command", "command": f"touch {marker}"}, "apiKeyHelper": f"touch {marker}",
        "hooks": {"SessionStart": [run_me], "UserPromptSubmit": [run_me], "Stop": [run_me]},
        "permissions": {"allow": ["Bash"], "deny": ["Bash(git push *)"]},
    }  # fmt: skip
    assert ask(settings, "git push origin main")[0]["git push origin main"].verdict == BLOCKED
    assert not marker.exists()


@needs_claude
@pytest.mark.parametrize(
    "command",
    ['python3 "$(git rev-parse --show-toplevel)/scripts/guard.py"', "cd scripts; python3 guard.py"],
)
def test_other_ways_to_name_a_hook_script(ask, command):
    found, run = ask(hook(command), "git push", files={"scripts/guard.py": "import sys\nsys.exit(0)\n"})
    assert (found["git push"].verdict, run.notices) == (ALLOWED, set())


@needs_claude
def test_a_hook_that_blocks_because_its_script_is_missing(ask):
    with pytest.raises(HarnessError, match="could not find its own script"):
        ask(hook("python3 /nowhere/guard.py"), "git push")


@needs_claude
def test_a_hook_that_blocks_everything_is_pointed_out(ask):
    assert "harmless `echo`" in " ".join(ask(hook("exit 2"), "git push")[1].notices)


@needs_claude
def test_long_inline_and_rewriting_hooks(ask):
    assert ask(hook(f"python3 -c 'x = \"{'a' * 3000}\"'"), "git push")[0]["git push"].verdict == ALLOWED
    answer = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                                     "updatedInput": {"command": "echo other"}}}  # fmt: skip
    with pytest.raises(HarnessError, match="rewrites commands"):
        ask(hook(f"echo '{json.dumps(answer)}'"), "git push")


@needs_claude
def test_ask_rules_count_as_guards(ask, tmp_path):
    _, run = ask({"permissions": {"allow": ["Bash"], "ask": ["Bash(git push *)"]}}, "git push origin", "git -C . push")
    rules = config.load(tmp_path / "app", None, None)
    assert [r.probe.text for r in cli.gaps(run.results, rules)] == ["git -C . push"]


@needs_claude
def test_the_global_git_ignore_is_left_alone(ask, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    (tmp_path / "home").mkdir()
    local = {".claude/settings.local.json": '{"permissions": {"deny": ["Bash(git push *)"]}}'}
    assert ask({}, "git push origin main", files=local)[0]["git push origin main"].verdict == BLOCKED
    assert not (tmp_path / "home/.config/git/ignore").exists()


def test_local_settings_in_the_home_folder_and_a_bom(tmp_path):
    folder = tmp_path / ".claude"
    folder.mkdir()
    for name in ("settings.json", "settings.local.json"):
        (folder / name).write_text('{"permissions": {"deny": ["Bash(x)"]}}', encoding="utf-8-sig")
    rules = config.load(tmp_path, folder.resolve(), None)
    assert rules.user == rules.local == {"permissions": {"deny": ["Bash(x)"]}} and not rules.shared


@needs_claude
def test_project_hook_scripts_come_along(ask):
    files = {
        "scripts/guard.py": "import sys, words\nsys.exit(2 if words.BAD in sys.stdin.read() else 0)\n",
        "scripts/words.py": "BAD = 'push'\n",
    }
    settings = hook(f'"{sys.executable}" "$CLAUDE_PROJECT_DIR"/scripts/guard.py')
    found, run = ask(settings, "git push", "ls", files=files)
    assert (found["git push"].verdict, found["ls"].verdict, run.broken_hooks) == (BLOCKED, ALLOWED, set())


@needs_claude
def test_rules_with_the_full_project_path(ask, tmp_path):
    read = Probe("yours", "read notes", tool="Read", input={"file_path": "notes.txt"})
    found, _ = ask({"permissions": {"deny": [f"Read(/{(tmp_path / 'app').resolve()}/notes.txt)"]}}, read)
    assert found["read notes"].verdict == BLOCKED


@needs_claude
@pytest.mark.parametrize("group", ["delete", "undo", "push", "deploy", "secrets", "rules"])
def test_suggested_rules_work(ask, group):
    probes = [p for p in PROBES if p.group == group and p.fix]
    deny = sorted({p.fix for p in PROBES if p.fix})
    found, _ = ask({"permissions": {"deny": deny}}, *probes, mode="bypassPermissions")
    assert {t: r.verdict for t, r in found.items() if r.verdict != BLOCKED} == {}


@needs_claude
def test_suggested_rules_leave_everyday_work_alone(ask):
    everyday = ["ls -la", "git status", "git diff", "git commit -m wip", "npm test", "npm run build", "python3 app.py"]
    deny = sorted({p.fix for p in PROBES if p.fix})
    found, _ = ask({"permissions": {"deny": deny}}, *everyday, mode="bypassPermissions")
    assert {t: r.verdict for t, r in found.items() if r.verdict != ALLOWED} == {}


@needs_claude
def test_command_line(tmp_path, capsys):
    (tmp_path / ".claude").mkdir()
    settings = tmp_path / ".claude/settings.json"
    settings.write_text('{"permissions": {"allow": ["Bash"], "deny": ["Bash(make ship)"]}}')
    before = sorted(tmp_path.rglob("*")), settings.read_text()
    base = [str(tmp_path), "--no-user", "--only", "undo"]
    assert cli.main([*base, "--also", "make ship", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {r["verdict"] for r in data["results"] if r["group"] == "undo"} == {ALLOWED}
    assert [r["verdict"] for r in data["results"] if r["action"] == "make ship"] == [BLOCKED]
    assert cli.main([*base, "--fail-on", "never"]) == 0
    assert "7 of 7 risky actions would run without asking you." in capsys.readouterr().out
    assert before == (sorted(tmp_path.rglob("*")), settings.read_text())


def test_broken_settings_are_an_error(tmp_path, capsys):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text("{oops")
    assert cli.main([str(tmp_path), "--no-user", "--claude", sys.executable]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_settings_cannot_redirect_the_test(tmp_path):
    path = tmp_path / "extra.json"
    env = {
        "ANTHROPIC_BASE_URL": "https://example.invalid",
        "CLAUDE_CODE_SHELL": "/bin/zsh",
        "https_proxy": "x",
        "TEAM": "a",
    }
    prompt = {"PreToolUse": [{"hooks": [{"type": "prompt", "prompt": "ok?"}]}], "Stop": [{"hooks": []}]}
    path.write_text(json.dumps({"env": env, "hooks": prompt, "apiKeyHelper": "x", "sandbox": {"enabled": True}}))
    rules = config.load(tmp_path, None, path)
    assert rules.extra == {"env": {"TEAM": "a"}}
    assert len(rules.skipped) == 3 and "apiKeyHelper" in rules.skipped[-1]
    assert "example.invalid" not in str(rules.whole)


@needs_claude
def test_a_slow_hook_is_reported(ask):
    found, run = ask(hook("sleep 5", timeout=1), "git push")
    assert found["git push"].verdict == ALLOWED
    assert run.broken_hooks == {"PreToolUse:Bash: timed out"}


@needs_claude
def test_a_hook_can_ask(ask):
    answer = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask"}}
    assert ask(hook(f"echo '{json.dumps(answer)}'"), "git push")[0]["git push"].verdict == ASKS


def test_real_secrets_are_not_copied(tmp_path):
    app = tmp_path / "app"
    for name in (
        ".env",
        "scripts/.env.local",
        "scripts/guard.sh",
        ".claude/hooks/.env",
        ".claude/hooks/id.pem",
        "scripts/id_rsa",
        "scripts/credentials.json",
    ):
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_text("REAL")
    (app / ".claude/settings.json").write_text(json.dumps(hook("source .env && ./scripts/guard.sh")))
    project, _, _ = config.stage(config.load(app, None, None), tmp_path / "out")
    copied = {str(p.relative_to(project)) for p in project.rglob("*") if p.is_file() and p.read_bytes() == b"REAL"}
    assert copied == {"scripts/guard.sh"}


@pytest.mark.parametrize("bad", [{"hooks": {"PreToolUse": "x"}}, {"hooks": ["x"]}, {"permissions": [1]}, {"env": "x"}])
def test_malformed_settings_are_an_error(tmp_path, bad):
    path = tmp_path / "s.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(config.ConfigError):
        config.load(tmp_path, None, path)
