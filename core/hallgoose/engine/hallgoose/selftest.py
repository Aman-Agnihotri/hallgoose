"""Runs the shared policy cases (tests/policy-cases.tsv) against this engine.

Each case runs in a throwaway fixture project that uses this install's policy
files, with two scopes: 'docs' (docs/** and README.md) and the real 'tooling'
scope. Every case also goes through 'explain', which must agree.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import explain
from .engine import decide
from .policy import SCOPE_HEADER

COLUMNS = ["id", "mode", "scope", "kind", "input", "expect", "rule"]
FIXTURE_SCOPES = {"docs": "docs/**\nREADME.md\n"}


@dataclass
class Case:
    id: str
    mode: str
    scope: str
    kind: str
    input: str
    expect: str
    rule: str
    line: int


def load_cases(path: Path) -> list[Case]:
    cases = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.startswith("#"):
            continue
        cols = raw.split("\t")
        if cols == COLUMNS:
            continue
        if len(cols) != len(COLUMNS):
            raise ValueError(f"{path.name} line {n}: expected {len(COLUMNS)} tab-separated columns, got {len(cols)}")
        cases.append(Case(*cols, line=n))
    return cases


def make_request(case: Case, root: str) -> dict:
    text = case.input.replace("{root}", root)
    # The in-process, installed CLI and adapter fixtures use sibling homes.
    text = text.replace("{home}", (Path(root).parent / "home").as_posix())
    req = {"harness": "selftest", "event": "pre_tool", "kind": case.kind, "project_root": root, "cwd": root}
    if case.kind == "shell":
        req["command"] = text.replace("{LF}", "\n").replace("{CRLF}", "\r\n")
    elif case.kind == "write":
        req["paths"] = text.split("|")
    elif case.kind == "mcp":
        tool, _, args = text.partition(" ")
        req["tool"] = tool
        req["arguments"] = json.loads(args) if args.strip() else {}
    elif case.kind == "subagent":
        req.update(json.loads(text))
    return req


class Fixture:
    def __init__(self, policy_dir: Path):
        self.tmp = tempfile.mkdtemp(prefix="hallgoose-selftest-")
        self.root = os.path.join(self.tmp, "project")
        self.hg = Path(self.root) / ".hallgoose"
        (self.hg / "scopes").mkdir(parents=True)
        for f in ("deny-commands.txt", "mcp-policy.txt", "roles.toml"):
            if (policy_dir / f).is_file():
                shutil.copy(policy_dir / f, self.hg / f)
        self.config = (policy_dir / "config.toml").read_text(encoding="utf-8")
        tooling = policy_dir / "scopes" / "tooling.txt"
        if tooling.is_file():
            shutil.copy(tooling, self.hg / "scopes" / "tooling.txt")
        for name, body in FIXTURE_SCOPES.items():
            (self.hg / "scopes" / f"{name}.txt").write_text(body, encoding="utf-8")
        (Path(self.root) / "docs").mkdir()
        # A minimal git dir: HEAD follows the active scope (work/<scope>), so
        # commit cases see the branch an activated scope would have.
        self.git = Path(self.root) / ".git"
        self.git.mkdir()
        (self.git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        self.home = os.path.join(self.tmp, "home")
        self.mode = None
        self.scope = None

    def set(self, mode: str, scope: str):
        if mode != self.mode:
            cfg = re.sub(r'(?m)^mode = "(standard|strict|audit)"', f'mode = "{mode}"', self.config)
            (self.hg / "config.toml").write_text(cfg, encoding="utf-8")
            self.mode = mode
        if scope != self.scope:
            active = self.hg / "scope-active.txt"
            if scope == "-":
                if active.exists():
                    active.unlink()
            else:
                body = (self.hg / "scopes" / f"{scope}.txt").read_text(encoding="utf-8")
                active.write_text(f"{SCOPE_HEADER} {scope}\n{body}", encoding="utf-8")
            branch = "main" if scope == "-" else f"work/{scope}"
            (self.git / "HEAD").write_text(f"ref: refs/heads/{branch}\n", encoding="utf-8")
            self.scope = scope

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def run_cases(cases_file: Path, policy_dir: Path, quiet: bool = False) -> tuple[int, list[str]]:
    cases = load_cases(cases_file)
    fx = Fixture(policy_dir)
    old_home = os.environ.get("HALLGOOSE_HOME")
    os.environ["HALLGOOSE_HOME"] = fx.home
    failures = []
    try:
        for c in cases:
            fx.set(c.mode, c.scope)
            req = make_request(c, fx.root)
            v = decide(req)
            want_rule = "" if c.rule == "-" else c.rule
            problems = []
            if v.decision != c.expect:
                problems.append(f"decision {v.decision}, want {c.expect}")
            if want_rule and v.rule != want_rule:
                problems.append(f"rule '{v.rule}', want '{want_rule}'")
            if c.kind != "stop":
                ev = explain_verdict(c, req)
                if (ev.get("decision"), ev.get("rule", "")) != (v.decision, v.rule):
                    problems.append(f"explain says {ev.get('decision')}/{ev.get('rule')}")
            if problems:
                failures.append(f"line {c.line} [{c.id}]: {'; '.join(problems)} "
                                f"(engine's answer to a test command: {v.reason})")
            elif not quiet:
                print(f"  ok: {c.id}")
    finally:
        if old_home is None:
            os.environ.pop("HALLGOOSE_HOME", None)
        else:
            os.environ["HALLGOOSE_HOME"] = old_home
        fx.close()
    return len(cases), failures


def explain_verdict(c: Case, req: dict) -> dict:
    import contextlib
    import io
    buf = io.StringIO()
    kw = {}
    if c.kind == "write":
        kw["write"] = req["paths"]
    elif c.kind == "shell":
        kw["command"] = req["command"]
    elif c.kind == "subagent":
        kw["subagent"] = {k: req[k] for k in ("action", "types") if k in req}
    else:
        kw["mcp"] = req["tool"]
        kw["arguments"] = req.get("arguments") or None
    with contextlib.redirect_stdout(buf):
        explain.run(req["project_root"], req["cwd"], as_json=True, **kw)
    return json.loads(buf.getvalue())
