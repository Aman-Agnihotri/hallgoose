"""The stop step: deterministic checks before an agent hands work back.

Fails closed when git is unusable. Checks attribution in unpushed commits,
secret material and credential assignments in the branch's changes (committed,
staged, unstaged and untracked), and that changed JSON (and YAML, when PyYAML
is installed) parses and changed shell scripts pass 'bash -n'.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from . import gitutil as G
from . import harness, project, secrets
from . import verdict as V

MAX_ATTEMPTS = 6
PROJECT_TIMEOUT = 30
MAX_UNTRACKED_BYTES = 1_000_000


def _deny(msg: str) -> V.Verdict:
    return V.deny("stop-checks", "pre-handoff verification failed. Fix the following before finishing:\n" + msg, V.INTERNAL)


def _assignment_block_text(snippets: list[str]) -> str:
    return (
        "- Possible plaintext credential assignments:\n"
        + "\n".join("    " + secrets.redact(h) for h in snippets[:10])
        + "\n  Replace the values with REPLACE_ME_<PURPOSE>, or stop again to leave them for a person."
    )


def run(request: dict, policy) -> V.Verdict:
    attempt = request.get("attempt") or 0
    try:
        attempt = int(attempt)
    except (TypeError, ValueError):
        attempt = 0
    if attempt >= MAX_ATTEMPTS:
        return V.allow(rule="stop-attempt-cap")
    root = request["project_root"]
    if not G.ok(root, "rev-parse", "--is-inside-work-tree"):
        return V.deny("stop-no-git", f"pre-handoff verification failed: git is not usable in '{root}'. Do not treat this as a pass; ask a person to run the checks from their shell.", V.INTERNAL)
    problems: list[str] = []

    if policy.forbid_attribution:
        try:
            unpushed = G.git(root, "log", "--branches", "--not", "--remotes", "--format=%h %B")
        except G.GitError:
            unpushed = ""
        from .shell.analyze import ATTRIBUTION
        m = ATTRIBUTION.search(unpushed)
        if m:
            problems.append(f"- An unpushed commit contains an attribution trailer ('{m.group(0)}'). Agents may not rewrite history, so stop and report the commit to a person.")

    base = G.resolve_base(root)
    try:
        changed = set(G.z_list(G.git(root, "diff", "--name-only", "-z", base)))
        untracked = G.z_list(G.git(root, "ls-files", "--others", "--exclude-standard", "-z"))
        diff = G.git(root, "diff", "--no-color", "-U0", base)
    except G.GitError as e:
        return V.deny("stop-no-git", f"pre-handoff verification failed: {e}", V.INTERNAL)
    changed.update(untracked)

    lines = G.added_lines(diff)
    for rel in untracked:
        p = Path(root) / rel
        try:
            if p.is_file() and p.stat().st_size <= MAX_UNTRACKED_BYTES:
                lines.extend(p.read_text(encoding="utf-8", errors="ignore").splitlines())
        except OSError:
            continue
    text = "\n".join(lines)
    if secrets.HIGH_CONFIDENCE.search(text):
        problems.append("- Secret-looking material in the changes (a private key block or a real credential). Remove it; use REPLACE_ME_<PURPOSE> placeholders.")
    assignment_records = secrets.find_assignment_records(lines)
    for rel in sorted(changed):
        if policy.category(rel)[0] == "secret" and (Path(root) / rel).exists():
            problems.append(f"- '{rel}' is a secret file and must not be added or changed by an agent.")

    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
    bash = project.bash_executable()
    for rel in sorted(changed):
        p = Path(root) / rel
        if not p.is_file():
            continue
        if rel.endswith(".json"):
            try:
                json.loads(p.read_text(encoding="utf-8"))
            except (ValueError, UnicodeDecodeError) as e:
                problems.append(f"- JSON parse failed: {rel} ({e})")
        elif rel.endswith((".yml", ".yaml")) and yaml is not None:
            try:
                list(yaml.safe_load_all(p.read_text(encoding="utf-8")))
            except Exception as e:  # noqa: BLE001 - any parser error counts
                problems.append(f"- YAML parse failed: {rel} ({str(e).splitlines()[0]})")
        elif rel.endswith(".sh"):
            if not bash:
                problems.append(f"- Checking {rel} requires bash (Git Bash on Windows).")
                continue
            r = subprocess.run([bash, "-n", str(p)], capture_output=True, timeout=30)
            if r.returncode != 0:
                first = r.stderr.decode("utf-8", "replace").strip().splitlines()[:1]
                problems.append(f"- bash -n failed for {rel}: {first[0] if first else 'syntax error'}")

    if policy.project_stop:
        script = Path(root) / "scripts" / "checks" / "project-rules.sh"
        if not bash or not script.is_file():
            problems.append("- Project verification requires bash (Git Bash on Windows) and scripts/checks/project-rules.sh.")
        else:
            try:
                status = project.run(root, bash, script, ["--worktree", base], timeout=PROJECT_TIMEOUT, quiet=True)
                if status:
                    problems.append(f"- Project checks failed (exit {status}). Run bash scripts/checks/project-rules.sh "
                                    f"--worktree {base} for details.")
            except (OSError, subprocess.TimeoutExpired) as exc:
                problems.append(f"- Project verification could not finish ({type(exc).__name__}). "
                                f"Run bash scripts/checks/project-rules.sh --worktree {base} for details.")

    if problems:
        if assignment_records:
            problems.append(_assignment_block_text([s for _, s in assignment_records]))
        return _deny("\n".join(problems))

    if assignment_records:
        snippets = [s for _, s in assignment_records]
        current_hashes = {d for d, _ in assignment_records}
        stop_key = request.get("stop_key")
        h_name = request.get("harness")
        if not (isinstance(stop_key, str) and stop_key and isinstance(h_name, str) and h_name):
            return _deny(_assignment_block_text(snippets))
        seen = harness.load_seen_assignments(root, h_name, stop_key)
        if seen is None:
            return _deny(_assignment_block_text(snippets))
        reported, warned = seen
        if current_hashes - reported:
            harness.save_seen_assignments(root, h_name, stop_key, reported | current_hashes, warned)
            return _deny(_assignment_block_text(snippets))
        if current_hashes - warned:
            if not harness.save_seen_assignments(root, h_name, stop_key, reported | current_hashes, warned | current_hashes):
                return _deny(_assignment_block_text(snippets))
            warn_msg = (
                f"{V.HONK} Leaving possible plaintext credential assignment(s) for a person to review:\n"
                + "\n".join("    " + secrets.redact(s) for s in snippets[:10])
                + "\nPre-commit and CI will still block these until they are removed or replaced."
            )
            return V.allow(rule="stop-assignment-warning", reason=warn_msg)
        return V.allow(rule="stop-checks")

    return V.allow(rule="stop-checks")
