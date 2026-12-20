"""Phase 4 gate using installed CLIs, linked worktrees and each harness's actual wrapper."""

import json
import os
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from helpers import BASH, HARNESSES, KIT, InstalledProject, git, run, tree
from test_adapters import call, decision
from hallgoose import engine, exchange, install, orchestration, policy, profiles
from hallgoose.install import InstallError
from hallgoose.policy import load_state


class ExchangeLocation(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows short paths")
    def test_enable_with_short_temp_path(self):
        import ctypes
        p = InstalledProject(("claude",))
        self.addCleanup(p.close)
        p.commit_all()
        buf = ctypes.create_unicode_buffer(32768)
        self.assertTrue(ctypes.windll.kernel32.GetShortPathNameW(p.tmp, buf, len(buf)))
        if Path(buf.value) == Path(p.tmp).resolve():
            self.skipTest("8.3 aliases are disabled on this volume")
        p.home = str(Path(buf.value) / "home")
        result = p.bin("orchestration", "enable")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        location = Path(p.bin("exchange").stdout.strip())
        self.assertEqual(location.parent, Path(p.tmp).resolve() / "home/exchange")
        self.assertTrue((location / "plans").is_dir())

    def test_linked_home_is_refused_before_enable(self):
        p = InstalledProject(("claude",))
        self.addCleanup(p.close)
        target = Path(p.tmp) / "elsewhere"
        target.mkdir()
        link = Path(p.tmp) / "alias"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
            self.addCleanup(link.rmdir)
        else:
            link.symlink_to(target, target_is_directory=True)
        p.home = str(link / "home")
        before = tree(p.root)
        result = p.bin("orchestration", "enable")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("free of links", result.stdout)
        self.assertEqual(tree(p.root), before)
        self.assertFalse((target / "home").exists())


class Workflow(unittest.TestCase):
    def setUp(self):
        self.p = InstalledProject(HARNESSES)
        self.addCleanup(self.p.close)
        self.root = Path(self.p.root).resolve()
        self.env = {"CODEX_HOME": str(self.root.parent / "codex"), "HALLGOOSE_HOME": str(self.root.parent / "home")}
        env = patch.dict(os.environ, self.env)
        env.start()
        self.addCleanup(env.stop)
        (self.p.hg / "scopes/pay.txt").write_bytes(b"src/**\ndocs/work/pay.md\n")
        self.hg("orchestration", "enable")
        self.hg("set-roles", "architect=codex:test", "implementer=antigravity:pro", "reviewer=claude:sonnet")
        self.p.commit_all()
        self.area = Path(self.hg("exchange").strip())

    def hg(self, *args, root=None, fails=False):
        root = root or self.root
        r = run([sys.executable, "-I", str(root / ".hallgoose/bin/hallgoose"), *args], root, env=self.env)
        self.assertEqual(r.returncode != 0, fails, f"{args} {r.stdout}\n{r.stderr}")
        self.assertNotIn("Traceback", r.stderr)
        return r.stdout

    def test_installed_roles_preserve_holds_and_stops_across_harnesses(self):
        for role in policy.ROLES:
            with self.subTest(role=role):
                body = (self.p.hg / f"roles/{role}.md").read_text(encoding="utf-8")
                for rule in ("read the assigned packet", "Only the designated human",
                             "direct read-only Git queries", "native file edits",
                             "On HONK, stop", "Never retry it through another role, tool",
                             "Only the lead sends progress", "independently reviewed",
                             "actual exit status"):
                    self.assertIn(rule, body)
                if role in ("orchestrator", "architect"):
                    self.assertIn("id: <id>\nscope: <scope>\nimplementer: work/<scope>\n", body)
                    self.assertIn("Holds section", body)
                codex = self.root / f".codex/agents/{role}.toml"
                self.assertEqual(tomllib.loads(codex.read_text(encoding="utf-8"))["developer_instructions"], body)
                for adapter in (".claude", ".agents"):
                    agent = self.root / adapter / f"agents/{role}.md"
                    self.assertEqual(agent.read_text(encoding="utf-8").split("---\n\n", 1)[1], body)

    def new(self, role):
        args = ["--scope", "pay", "--packet", "p1"] if role == "implementer" else []
        self.hg("worktree", "new", role, *args)
        root = self.root.parent / ("project-" + role + ("-pay" if args else ""))
        self.assertEqual(git(root, "status", "--porcelain").stdout, "")
        self.assertEqual(Path(self.hg("exchange", root=root).strip()), self.area)
        return root

    def hook(self, root, h, tool, data, want):
        if h == "antigravity":
            payload = {"cwd": str(root), "workspacePaths": [str(root)], "toolCall": {"name": tool, "args": data}}
        else:
            payload = {"cwd": str(root), "tool_name": tool, "tool_input": data}
        project = SimpleNamespace(root=str(root), home=self.env["HALLGOOSE_HOME"])
        out, result = call(project, h, "pre-tool", payload, env=self.env)
        self.assertIsNotNone(out, result.stderr)
        self.assertEqual(decision(h, out)[0], want, (h, data, out))

    def write(self, root, h, path, allow):
        tool, data = {
            "codex": ("apply_patch", {"input": f"*** Begin Patch\n*** Add File: {path}\n+x\n*** End Patch"}),
            "claude": ("Write", {"file_path": str(path), "content": "x"}),
            "antigravity": ("write_file", {"Path": str(path), "Content": "x"}),
        }[h]
        self.hook(root, h, tool, data, "allow" if allow else "deny")

    @unittest.skipUnless(BASH, "requires the real hook wrappers")
    def test_packet_through_three_providers(self):
        planner = self.new("orchestrator")
        architect = self.new("architect")
        reviewer = self.new("reviewer")
        profile = tomllib.loads(profiles.path(reviewer).read_text(encoding="utf-8"))
        permissions = profile["permissions"][profile["default_permissions"]]
        self.assertIs(permissions["network"]["enabled"], False)
        self.assertEqual(permissions["filesystem"], {":root": "read", str(self.area / "reviews"): "write"})
        packet = self.area / "packets/p1.md"
        self.write(planner, "claude", packet, True)
        packet.write_text("id: p1\nscope: pay\nimplementer: work/pay\n\nUpdate src/pay.py\n", encoding="utf-8")
        impl = self.new("implementer")
        self.assertIn("reports", profiles.path(impl).read_text())
        for who, harness, allowed in ((planner, "claude", {"plans", "packets"}),
                                      (architect, "codex", {"packets", "memory"}),
                                      (impl, "antigravity", {"reports/p1"}),
                                      (reviewer, "claude", {"reviews"})):
            for area in ("plans", "packets", "memory", "reports/p1", "reports/p2", "reviews"):
                self.write(who, harness, self.area / area / "entry.md", area in allowed)
            self.write(who, harness, who / "src/pay.py", who == impl)
            self.write(who, harness, who / "README.md", False)
            self.hook(who, harness, "run_command" if harness == "antigravity" else "Bash",
                      {"command": "git push", "CommandLine": "git push"}, "deny")
        self.write(impl, "antigravity", packet, False)
        self.write(impl, "antigravity", impl / "docs/work/pay.md", True)
        (impl / "src").mkdir()
        (impl / "src/pay.py").write_bytes(b"pass\n")
        (impl / "docs/work/pay.md").write_bytes(b"Done\n")
        git(impl, "add", "src/pay.py", "docs/work/pay.md")
        self.hg("check", "pre-commit", root=impl)
        git(impl, "commit", "-m", "feat: implement payment packet")
        (self.area / "reports/p1/result.md").write_text(git(impl, "rev-parse", "HEAD").stdout)
        packet.write_text("id: p1\nscope: pay\nimplementer: work/other\n")
        self.write(impl, "antigravity", self.area / "reports/p1/result.md", False)
        self.assertIn("work/pay", self.hg("worktree", "list"))
        self.assertIn("antigravity:pro (local)", self.hg("roles"))
        self.assertEqual(self.p.status(), "")

    @unittest.skipUnless(BASH, "requires the real hook wrappers")
    def test_subagent_worktree_proof(self):
        arch = self.new("architect")
        impl = self.new("implementer")
        self.hook(impl, "claude", "Agent", {"subagent_type": "architect"}, "deny")
        self.hook(impl, "claude", "Agent", {"subagent_type": " architect "}, "deny")
        self.hook(arch, "claude", "Task", {"subagent_type": "architect"}, "allow")
        self.hook(impl, "codex", "spawn_agent", {"agent_type": "architect"}, "deny")
        spec = {"TypeName": "architect", "Workspace": str(arch)}
        self.hook(impl, "antigravity", "invoke_subagent", {"Subagents": [spec]}, "allow")
        self.hook(impl, "antigravity", "invoke_subagent", dict(spec, Workspace=str(impl)), "deny")
        self.hook(impl, "antigravity", "invoke_subagent", dict(spec, Workspace=str(self.root)), "deny")
        exchange.marker(arch).unlink()
        self.hook(impl, "antigravity", "invoke_subagent", spec, "deny")

    def test_role_rights_survive_audit_scratch_and_aliases(self):
        self.hg("worktree", "adopt", "architect")
        self.p.set_mode("audit")
        def verdict(**request):
            return engine.decide(dict(request, project_root=str(self.root)))
        self.assertTrue(verdict(kind="write", paths=["docs/a.md"]).denied)
        self.assertTrue(verdict(kind="write", paths=[str(self.area / "memory/../plans/x")]).denied)
        self.assertTrue(verdict(kind="shell", command=f"echo x > '{self.area}/plans/x'").denied)
        self.assertTrue(verdict(kind="write", paths=[str(self.area / "memory/.env")]).denied)
        self.assertTrue(verdict(kind="write", paths=[str(profiles.path(self.root))]).denied)
        self.assertIn("locked", self.hg("set-scope", "pay", fails=True))
        self.assertFalse((self.p.hg / "scope-active.txt").exists())
        if os.name != "nt":
            (self.area / "memory/alias").symlink_to(self.area / "plans")
            self.assertTrue(verdict(kind="write", paths=[str(self.area / "memory/alias/x")]).denied)
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: pay\nsrc/**\n")
        self.assertEqual(verdict(kind="write", paths=["src/x"]).rule, "state-error")

    def test_project_render_local_override_upgrade_and_disable(self):
        f = self.root / ".codex/agents/architect.toml"
        self.assertNotIn("model", tomllib.loads(f.read_text()))
        self.hg("set-roles", "architect=codex:other")
        self.assertEqual(self.p.status(), "")
        self.hg("set-roles", "architect=codex:default", "--project")
        self.assertEqual(tomllib.loads(f.read_text())["model"], "default")
        self.assertIn("codex:other (local)", self.hg("roles"))
        self.hg("set-roles", "architect=unknown:bad", fails=True)
        self.p.commit_all()
        self.hg("remove", "codex")
        self.assertFalse(f.exists())
        self.hg("add", "codex", "--from", str(KIT))
        self.hg("upgrade", "--from", str(KIT))
        self.assertEqual(self.p.status(), "")
        raw = f.read_bytes()
        f.write_bytes(raw + b"# mine\n")
        before = tree(self.root)
        self.hg("orchestration", "disable", fails=True)
        self.assertEqual(before, tree(self.root))
        f.write_bytes(raw)
        self.hg("orchestration", "disable")
        self.assertFalse(f.exists())
        self.assertFalse((self.root / "docs/work/_template.md").exists())
        self.assertTrue((self.root / ".githooks/pre-commit").exists())
        self.assertTrue((self.p.hg / "roles.local.toml").exists())
        self.assertTrue(self.area.exists())
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"# personal agent\n")
        before = tree(self.root)
        self.assertIn("Move it aside", self.hg("orchestration", "enable", fails=True))
        self.assertEqual(before, tree(self.root))

    def test_adoption_profiles_and_fail_closed_strict(self):
        git(self.root, "switch", "-c", "work/pay")
        self.hg("worktree", "adopt")
        dest = profiles.path(self.root)
        self.assertFalse(dest.is_relative_to(self.root))
        self.assertEqual(self.p.status(), "")
        state = load_state(self.root)
        standard, roots, wider = profiles.compile_profile(self.root, state, strict=False)
        config = tomllib.loads(standard.decode())
        self.assertIs(config["permissions"][config["default_permissions"]]["network"]["enabled"], False)
        self.assertEqual(dest.read_bytes(), standard)
        self.assertIn(self.root / "docs/work", roots)
        self.assertEqual(wider, ["docs/work/pay.md"])
        exact, roots, wider = profiles.compile_profile(self.root, state, strict=True)
        self.assertIn(self.root / "docs/work/pay.md", roots)
        self.assertNotIn(self.root / "docs/work", roots)
        self.assertFalse(wider)
        self.p.set_mode("strict")
        self.assertIn("strict", self.hg("launch", fails=True))
        self.hg("worktree", "adopt")
        self.assertEqual(dest.read_bytes(), exact)
        old = dest.read_bytes()
        (self.p.hg / "scopes/wide.txt").write_bytes(b"src/*.py\n")
        self.assertIn("exactly", self.hg("set-scope", "wide", "--branch", fails=True))
        self.assertEqual(dest.read_bytes(), old)
        self.assertEqual(git(self.root, "branch", "--show-current").stdout.strip(), "work/pay")
        dest.write_bytes(old + b"# changed\n")
        report = json.loads(self.hg("doctor", "--json", "--no-hook-run", fails=True))
        self.assertIn("profile contents differ", str(report))
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["src/x"], "harness": "codex"})["rule"],
                         "strict-unavailable")

    def test_custom_handoff_template_needs_tooling(self):
        config = self.p.hg / "config.toml"
        config.write_bytes(config.read_bytes().replace(b'"docs/work"', b'"notes/handoff"'))
        self.hg("orchestration", "enable")
        template = "notes/handoff/_template.md"
        self.assertTrue((self.root / template).is_file())
        (self.p.hg / "scopes/pay.txt").write_bytes(b"notes/handoff/**\n")
        git(self.root, "switch", "-c", "work/pay")
        self.hg("worktree", "adopt")
        self.assertEqual(self.p.guard({"kind": "write", "paths": [template]})["rule"], "guard-file")
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["notes/handoff/pay.md"]})["decision"], "allow")
        git(self.root, "add", template)
        self.assertIn("guard-file", self.hg("check", "pre-commit", fails=True))
        config.write_bytes(config.read_bytes().replace(b'"notes/handoff"', b'"../outside"'))
        self.assertIn("handoff_dir", self.hg("check", "config", fails=True))

    def test_implementer_state_recovery_preserves_packet(self):
        git(self.root, "switch", "-c", "work/pay")
        self.assertIn("worktree adopt", self.hg("set-scope", "pay", fails=True))
        self.hg("worktree", "adopt", "--packet", "p1")
        read = {"kind": "shell", "command": "git status", "project_root": str(self.root)}
        git(self.root, "switch", "main")
        self.assertIn("git switch work/pay", self.p.guard(read)["reason"])
        self.assertIn("git switch work/pay", self.hg("launch", fails=True))
        report = self.hg("doctor", "--json", "--no-hook-run", fails=True)
        self.assertIn("git switch work/pay", report)
        self.assertNotIn("run worktree adopt again", report)
        git(self.root, "switch", "work/pay")
        (self.p.hg / "scopes/pay.txt").write_bytes(b"src/pay/**\n")
        fix = "hallgoose worktree adopt --packet p1"
        for mode in ("strict", "standard"):
            self.p.set_mode(mode)
            blocked = self.p.guard(read)
            self.assertEqual(blocked["rule"], "state-error")
            self.assertIn(fix, blocked["reason"])
        self.assertIn(fix, self.hg("doctor", "--json", "--no-hook-run", fails=True))
        self.hg(*fix.split()[1:])
        self.assertEqual(load_state(self.root).packet, "p1")
        with patch.object(policy, "load_policy", side_effect=AssertionError("duplicate policy load")), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected subprocess")):
            self.assertFalse(engine.decide(read).denied)

    def launch_command(self):
        manifest = install.read_manifest(self.root)
        run_process = subprocess.run
        launched = []

        def intercept(cmd, **kwargs):
            if cmd[0] in ("codex", "claude", "agy"):
                launched.append((cmd, kwargs))
                return subprocess.CompletedProcess(cmd, 0)
            return run_process(cmd, **kwargs)

        with patch.object(subprocess, "run", side_effect=intercept):
            self.assertEqual(orchestration.launch(self.root, manifest), 0)
        self.assertEqual(len(launched), 1)
        return launched[0]

    def test_default_claude_launch_uses_aliases(self):
        (self.p.hg / "roles.local.toml").unlink()
        for role, model in (("orchestrator", "sonnet"), ("architect", "opus"), ("implementer", "sonnet")):
            if role == "implementer":
                git(self.root, "switch", "-c", "work/pay")
            self.hg("worktree", "adopt", role)
            cmd, _ = self.launch_command()
            self.assertEqual(cmd, ["claude", "--model", model, "--agent", role, "--add-dir", str(self.area)])
            agent = self.root / ".claude/agents" / f"{role}.md"
            self.assertIn(f"model: {model}\n", agent.read_text(encoding="utf-8"))

    def test_launcher_uses_local_choice_and_worktree_profile(self):
        self.hg("worktree", "adopt", "architect")
        os.environ["HALLGOOSE_CODEX_PROFILE"] = "inherited"
        for choice, binary in (("codex:test", "codex"), ("claude:sonnet", "claude"), ("antigravity:pro", "agy")):
            self.hg("set-roles", "architect=" + choice)
            cmd, kwargs = self.launch_command()
            self.assertEqual(cmd[0], binary)
            self.assertEqual(cmd[cmd.index("--model") + 1], choice.split(":")[1])
            self.assertEqual(kwargs["cwd"], self.root)
            self.assertNotIn("HALLGOOSE_CODEX_PROFILE", kwargs["env"])
            if binary == "codex":
                self.assertEqual(cmd[cmd.index("--profile") + 1], profiles.name(self.root))
            else:
                self.assertEqual(cmd[cmd.index("--agent") + 1], "architect")
                self.assertIn(str(self.area), cmd)
        self.assertEqual(self.p.status(), "")

    def test_verified_profile_binds_session_and_invalidates_on_change(self):
        arch = self.new("architect")
        state = load_state(arch)
        writes = profiles.compile_profile(arch, state)[1]
        prompt = "<permissions instructions>\nThe writable roots are " + ", ".join(chr(96) + str(p) + chr(96) for p in writes)
        result = json.dumps([{"content": [{"text": prompt}]}]).encode()
        with patch.object(profiles.shutil, "which", return_value=sys.executable), patch.object(
                profiles.subprocess, "run", side_effect=[subprocess.CompletedProcess([], 0, result),
                                                        subprocess.CompletedProcess([], 0, b"hallgoose-probe-ok\n")]):
            profiles.verify(arch, state)
            self.assertTrue(profiles.verified(arch, state))
            self.assertFalse(profiles.verified(arch, state, session=True))
            os.environ["HALLGOOSE_CODEX_PROFILE"] = profiles.fingerprint(arch, state)
            self.assertTrue(profiles.verified(arch, state, session=True))
            (profiles.home() / "config.toml").write_text('sandbox_mode = "workspace-write"\n')
            self.assertFalse(profiles.verified(arch, state, session=True))
            with self.assertRaises(InstallError):
                profiles.verify(arch, state)
            self.assertFalse(profiles.receipt(arch).exists())
