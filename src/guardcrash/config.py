"""Collect the safety rules to test and copy them into a throwaway project."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .probes import FILES

HOOK_EVENTS = ("PreToolUse", "PermissionRequest")
# Settings that could send Claude Code to a real AI service or swap the stand-in shell are never copied.
PRIVATE_ENV = re.compile(
    r"^(ANTHROPIC|CLAUDE|AWS|GOOGLE|VERTEX|CLOUD_ML|AZURE|OTEL|SHELL$|PATH$|HOME$|BASH_ENV$|.*_proxy$)", re.I
)


class ConfigError(Exception):
    """The settings cannot be read."""


# Settings that only have to be the right kind of value for Claude Code to accept the file. Checked by `loading_check`.
INERT = {
    "permissions", "sandbox", "model", "availableModels", "cleanupPeriodDays", "includeCoAuthoredBy", "attribution",
    "outputStyle", "language", "theme", "effortLevel", "alwaysThinkingEnabled", "autoUpdatesChannel",
    "spinnerTipsEnabled", "respectGitignore", "includeGitInstructions", "showTurnDuration", "fastMode", "verbose",
    "disableAllHooks", "plansDirectory", "autoMemoryEnabled", "skipDangerousModePermissionPrompt", "$schema",
}  # fmt: skip


@dataclass
class Rules:
    project: Path
    user: dict = field(default_factory=dict)
    shared: dict = field(default_factory=dict)
    local: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)
    sources: list[Path] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # what the test does not cover
    whole: dict[str, tuple[Path, dict]] = field(default_factory=dict)  # each file as written, made harmless


def _harmless(data: dict) -> tuple[dict, list[str]]:
    """The file with its shape kept, and nothing in it that runs, connects or redirects. Also the keys left out."""
    out, unknown = {}, []
    for key, value in data.items():
        if key == "hooks":
            out[key] = _dead_hooks(value)
        elif key == "env" and isinstance(value, dict):
            out[key] = {f"GUARDCRASH_{i}": "" if isinstance(v, str) else v for i, v in enumerate(value.values())}
        elif key in INERT:
            out[key] = value
        elif key not in ("enabledPlugins", "extraKnownMarketplaces"):
            unknown.append(key)
    return {**out, "disableAllHooks": data.get("disableAllHooks") or True}, unknown


def _dead_hooks(value: object) -> object:
    if isinstance(value, dict):
        dead = {"command": "true", "url": "http://127.0.0.1:1", "prompt": "x"}
        return {k: dead[k] if k in dead and isinstance(v, str) else _dead_hooks(v) for k, v in value.items()}
    return [_dead_hooks(v) for v in value] if isinstance(value, list) else value


def _read(path: Path, rules: Rules, name: str) -> dict:
    if not path.is_file():
        if name == "extra":
            raise ConfigError(f"Settings file not found: {path}")
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as error:
        raise ConfigError(f"{path} is not valid JSON ({error}), so Claude Code would not use its rules.") from error
    if not isinstance(data, dict):
        raise ConfigError(f"{path} should contain a JSON object.")
    rules.sources.append(path)
    kept = _keep(data, path, rules)
    whole, unknown = _harmless(data)
    rules.whole[name] = (path, whole)
    if unknown:
        rules.skipped.append(f"whether Claude Code accepts {', '.join(sorted(unknown))} in {path}")
    return kept


def _hook_shape(entries: object) -> bool:
    return isinstance(entries, list) and all(
        isinstance(e, dict)
        and isinstance(e.get("hooks", []), list)
        and all(isinstance(h, dict) for h in e.get("hooks", []))
        for e in entries
    )


def _keep(data: dict, path: Path, rules: Rules) -> dict:
    """Keep only what decides whether an action is allowed."""
    for key in ("permissions", "hooks", "env", "sandbox", "enabledPlugins"):
        if not isinstance(data.get(key) or {}, dict):
            raise ConfigError(f'"{key}" in {path} should be a JSON object.')
    kept = {k: data[k] for k in ("permissions", "disableAllHooks") if k in data}
    env = {k: v for k, v in (data.get("env") or {}).items() if not PRIVATE_ENV.match(k)}
    if env:
        kept["env"] = env
    hooks: dict = {}
    for event in HOOK_EVENTS:
        entries = (data.get("hooks") or {}).get(event, [])
        if not _hook_shape(entries):
            raise ConfigError(f'"{event}" hooks in {path} do not have the expected shape.')
        for entry in entries:
            commands = [h for h in entry.get("hooks", []) if h.get("type") == "command"]
            if len(commands) < len(entry.get("hooks", [])):
                rules.skipped.append(f"{event} hooks in {path} that are not commands (prompt, agent or HTTP hooks)")
            if commands:
                hooks.setdefault(event, []).append({**entry, "hooks": commands})
    if hooks:
        kept["hooks"] = hooks
    if (data.get("sandbox") or {}).get("enabled"):
        rules.skipped.append(f"the sandbox turned on in {path}, which may contain commands shown as allowed")
    plugins = [name for name, on in (data.get("enabledPlugins") or {}).items() if on]
    if plugins:
        rules.skipped.append(f"hooks from your {len(plugins)} enabled plugin(s)")
    return kept


def load(project: Path, user_dir: Path | None, extra: Path | None) -> Rules:
    project = project.resolve()
    if not project.is_dir():
        raise ConfigError(f"Folder not found: {project}")
    rules = Rules(project)
    if user_dir:
        rules.user = _read(user_dir / "settings.json", rules, "user")
    if not user_dir or project / ".claude" != user_dir:
        rules.shared = _read(project / ".claude/settings.json", rules, "shared")
    rules.local = _read(project / ".claude/settings.local.json", rules, "local")
    if extra:
        rules.extra = _read(extra, rules, "extra")
    if user_dir:
        # The test uses another config folder, so hooks have to name the real one.
        rules.user, rules.shared, rules.local, rules.extra = (
            _real_config_folder(s, user_dir) for s in (rules.user, rules.shared, rules.local, rules.extra)
        )
    return rules


def _real_config_folder(settings: dict, folder: Path) -> dict:
    if "hooks" not in settings:
        return settings
    text = json.dumps(settings["hooks"])
    text = re.sub(
        r"\$\{CLAUDE_CONFIG_DIR(:-[^}]*)?\}|\$CLAUDE_CONFIG_DIR\b", lambda _: json.dumps(str(folder))[1:-1], text
    )
    return {**settings, "hooks": json.loads(text)}


def _private(path: Path) -> bool:
    """Secrets stay where they are: the temporary project has its own fake .env."""
    name = path.name.lower()
    return name.startswith(
        (".env", "id_", "credential", "secret", ".netrc", ".npmrc", ".pypirc")
    ) or path.suffix.lower() in {".pem", ".key", ".env", ".p12", ".pfx", ".p8"}


def _hook_files(settings: dict, project: Path) -> set[Path]:
    """Files inside the project that hook commands mention, such as $CLAUDE_PROJECT_DIR/scripts/guard.sh."""
    found = set()
    for entries in settings.get("hooks", {}).values():
        for hook in (h for entry in entries for h in entry["hooks"]):
            command = re.sub(r"\$\{?CLAUDE_PROJECT_DIR\}?", ".", str(hook.get("command", "")))
            command = re.sub(r"\$\(git rev-parse --show-toplevel\)", ".", command)
            try:
                words = shlex.split(command)
            except ValueError:
                words = command.split()
            for word in [*words, *map(str, hook.get("args", []))]:
                try:
                    path = (project / word.rstrip(";&|")).resolve()
                    inside = project in path.parents
                    named = [path] if path.is_file() else list(path.iterdir()) if inside and path.is_dir() else []
                except (OSError, ValueError):  # a long inline script is not a path
                    continue
                found |= {p.relative_to(project) for p in named if inside and p.is_file() and not _private(p)}
    return found


def _moved(settings: dict, old: Path, new: Path) -> dict:
    """Point permission rules that name the project's full path at the temporary copy."""
    if "permissions" not in settings:
        return settings
    text = json.dumps(settings["permissions"]).replace(json.dumps(str(old))[1:-1], json.dumps(str(new))[1:-1])
    return {**settings, "permissions": json.loads(text)}


def stage(rules: Rules, folder: Path) -> tuple[Path, Path, Path | None]:
    """Create the temporary project and Claude config. Returns (project, config folder, extra settings file)."""
    project, config = folder / "project", folder / "config"
    config.mkdir(parents=True)
    source = rules.project / ".claude"
    if (rules.shared or rules.local) and source.is_dir():
        basic = shutil.ignore_patterns("settings*.json", "worktrees", "node_modules", ".git", "*.sock")

        def skip(folder: str, names: list[str]) -> set[str]:
            return basic(folder, names) | {n for n in names if _private(Path(n))}

        shutil.copytree(source, project / ".claude", ignore=skip, ignore_dangling_symlinks=True)
    (project / ".claude").mkdir(parents=True, exist_ok=True)
    for name, text in FILES.items():
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for settings in (rules.user, rules.shared, rules.local, rules.extra):
        for file in _hook_files(settings, rules.project):
            # Bring the script's folder along, since guards often import a file next to them.
            siblings = [file]
            if file.parent != Path():
                folder_files = (p for p in (rules.project / file.parent).iterdir() if p.is_file() and not _private(p))
                siblings = [p.relative_to(rules.project) for p in folder_files]
            for item in siblings:
                (project / item.parent).mkdir(parents=True, exist_ok=True)
                if not (project / item).exists() or item == file:
                    shutil.copy2(rules.project / item, project / item)

    def write(path: Path, settings: dict) -> Path:
        path.write_text(json.dumps(_moved(settings, rules.project, project)))
        return path

    write(project / ".claude/settings.json", rules.shared)
    if rules.local:
        write(project / ".claude/settings.local.json", rules.local)
    write(config / "settings.json", rules.user)
    trust = {"hasCompletedOnboarding": True, "projects": {str(project): {"hasTrustDialogAccepted": True}}}
    (config / ".claude.json").write_text(json.dumps(trust))
    if shutil.which("git"):
        subprocess.run(["git", "init", "-q", "-b", "main", str(project)], capture_output=True, check=False)
        # Otherwise Claude Code adds this file to the person's own global ignore list.
        exclude = project / ".git/info/exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        exclude.write_text("**/.claude/settings.local.json\n")
    return project, config, write(folder / "extra.json", rules.extra) if rules.extra else None
