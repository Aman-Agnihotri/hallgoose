"""Local, advisory check evidence. Never an input to a permission decision."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, checks, gitutil as G, repo
from .canary import worktree_key
from .install import _is_link

RUN = re.compile("[0-9a-f]{32}")
SLOT = re.compile("[0-9a-f]{16}")
SHA = re.compile("[0-9a-f]{40}|[0-9a-f]{64}")
SOURCE = "candidate-worktree"
LIMIT = 16384
ERRORS = (OSError, ValueError, RuntimeError, KeyError, TypeError, OverflowError)


class EvidenceUnavailable(ValueError):
    pass


def _require(ok):
    if not ok:
        raise ValueError("invalid evidence")


def _utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _timestamp(value):
    stamp = datetime.fromisoformat(value)
    _require(stamp.tzinfo == timezone.utc and stamp.isoformat(timespec="microseconds") == value)
    return stamp


def compare(check, base, head):
    """Compare a success claim against an observed result, independent of path counts."""
    if not check or type(check.get("exit")) is not int or check["exit"] != 0:
        return "unverified"
    if (check.get("base"), check.get("head")) != (base, head):
        return "stale"
    return "current"


def _git_path(root, *args):
    raw = G.git(root, "rev-parse", "--path-format=absolute", *args, text=False).removesuffix(b"\n")
    try:
        name = raw.decode("utf-8")
        if os.name == "posix" and os.fsencode(name) != raw:
            raise EvidenceUnavailable(f"Cannot represent {args[-1]} path on this filesystem.")
    except UnicodeError as exc:
        raise EvidenceUnavailable(f"Cannot verify {args[-1]} path as UTF-8.") from exc
    path = Path(name)
    _require(path.is_absolute())
    return path


def _physical(root):
    """Distinguish replacement checkouts without changing shared Hallgoose IDs."""
    ids = []
    for path in (Path(root), _git_path(root, "--git-dir"), _git_path(root, "--git-common-dir")):
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode) or not info.st_ino:
            raise EvidenceUnavailable("Evidence needs filesystem identifiers for the checkout.")
        ids.append((info.st_dev, info.st_ino))
    return hashlib.sha256(json.dumps(ids).encode()).hexdigest()


def _history(root):
    # Both mechanisms change the attribution range even with replacements disabled.
    if G.git(root, "rev-parse", "--is-shallow-repository").strip() != "false":
        raise EvidenceUnavailable("Evidence requires full history. Use a non-shallow checkout.")
    path = _git_path(root, "--git-path", "info/grafts")
    try:
        path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise EvidenceUnavailable("Cannot inspect Git's info/grafts path.") from exc
    raise EvidenceUnavailable("Evidence requires a checkout without info/grafts.")


def _evidence_root():
    # Probe the actual option separately from repository discovery and its errors.
    try:
        G.git(os.getcwd(), "version")
    except G.EvidenceOverride:
        raise
    except G.GitError as exc:
        raise EvidenceUnavailable("Evidence requires Git 2.45 or newer with --no-lazy-fetch.") from exc
    root = str(_git_path(os.getcwd(), "--show-toplevel"))
    _history(root)
    return root


def _resolve(root, name):
    oid = G.git(root, "rev-parse", "--verify", "--end-of-options", name + "^{commit}").strip()
    _require(SHA.fullmatch(oid))
    return oid


def _base_ref(root, name):
    code, ref, error = G.run(root, "-c", "core.warnAmbiguousRefs=true", "rev-parse",
                             "--symbolic-full-name", "--verify", "--end-of-options", name)
    # Ambiguity can produce empty stdout and exit zero. A pinned SHA normally prints nothing.
    if code or (not ref and error) or "\ufffd" in ref:
        raise EvidenceUnavailable("Use an unambiguous base such as refs/remotes/origin/main or its full SHA.")
    return ref.removesuffix("\n")


def _remote(root, name):
    # rev-parse follows symbolic refs, losing the original alias (including origin -> origin/HEAD).
    candidates = {f"refs/remotes/{name}", f"refs/remotes/{name}/HEAD"}
    if name.startswith("remotes/"):
        candidates.add("refs/" + name)
    if name.startswith("refs/remotes/"):
        candidates.add(name)
    # Let Git look up each spelling. Enumeration can miss a differently cased loose ref.
    diagnostic = "Use a direct remote-tracking base such as origin/main, or its full SHA."
    for candidate in sorted(candidates):
        code, _, _ = G.run(root, "symbolic-ref", "-q", "--no-recurse", candidate)
        if code != 1:  # 0 means symbolic. Only 1 means non-symbolic or absent.
            raise EvidenceUnavailable(diagnostic)
    ref = _base_ref(root, name)
    _require(len(ref) <= 512 and (not ref or ref.isprintable()))
    if ref.lower().startswith("refs/remotes/") and ref not in candidates:
        raise EvidenceUnavailable(diagnostic)
    return ref if ref.startswith("refs/remotes/") else None


def _status(root):
    # Disable optional index writes and external helpers during inspection.
    args = ["--no-optional-locks", "-c", "core.fsmonitor=false"]
    code, keys, _ = G.run(root, "config", "--name-only", "--get-regexp", r"^filter\..*\.(clean|process|required)$")
    _require(code in (0, 1))
    for key in keys.splitlines():
        args.extend(["-c", key + ("=false" if key.endswith(".required") else "=")])
    # Lowercase tags mark assume-unchanged. S (or s) marks skip-worktree.
    entries = G.git(root, *args, "ls-files", "-v", "-z")
    if any(entry[0] != "H" for entry in G.z_list(entries)):
        raise EvidenceUnavailable("Evidence needs a normal index without hidden or unmerged entries.")
    raw = G.git(root, *args, "status", "--porcelain=v1", "-z", "--no-renames",
                "--untracked-files=normal", "--ignore-submodules=none")
    flags = [item[:2] for item in G.z_list(raw)]
    return dict(staged=any(x[0] not in " ?" for x in flags),
                unstaged=any(x[1] not in " ?" for x in flags), untracked="??" in flags)


def _fingerprint(directory, *, engine=False):
    """Hash actual inputs, including ignored files, without persisting filenames."""
    digest = hashlib.sha256()

    def visit(folder):
        for p in sorted(folder.iterdir()):
            if p.name == "__pycache__" or p.suffix == ".pyc":
                continue
            _require(not _is_link(p))
            if p.is_dir():
                visit(p)
            elif not engine or p.suffix == ".py":
                _require(p.is_file())
                digest.update(p.relative_to(directory).as_posix().encode() + b"\0")
                with p.open("rb") as f:
                    digest.update(hashlib.file_digest(f, "sha256").digest())

    _require(not _is_link(directory))
    if directory.exists():
        visit(directory)
    return digest.hexdigest()


def _branch(root):
    # --short can add "heads/" when a tag and branch have the same name.
    code, ref, _ = G.run(root, "symbolic-ref", "-q", "HEAD")
    if code == 1:
        return ""  # detached
    _require(code == 0 and ref.startswith("refs/heads/"))
    return ref.strip().removeprefix("refs/heads/")


def _snapshot(root, base, head):
    override = os.environ.get("HALLGOOSE_CI_BASE_SHA")
    tip = base if override is None else override
    _require(SHA.fullmatch(tip) and _resolve(root, tip) == tip)
    policy = Path(root, ".hallgoose")
    scripts = Path(root, "scripts")
    _require(not _is_link(scripts))
    trees = [G.git(root, "ls-tree", rev, "--", ".hallgoose") for rev in (tip, head)]
    comparison = "unknown"
    if all(t.startswith("040000 tree ") for t in trees):
        comparison = "same" if trees[0] == trees[1] else "different"
    return dict(clone=repo.repo_id(root), worktree=worktree_key(root), physical=_physical(root), version=__version__,
                platform=os.name, branch=_branch(root), base=base, head=head,
                checkout=_resolve(root, "HEAD"), tree=G.git(root, "rev-parse", head + "^{tree}").strip(),
                tip=tip, tip_source="base" if override is None else "environment",
                policy_source=SOURCE, policy_comparison=comparison,
                engine=_fingerprint(Path(__file__).parent, engine=True),
                policy=_fingerprint(policy), scripts=_fingerprint(scripts / "checks"),
                **_status(root))


def _directory(root):
    path = repo.hallgoose_home().absolute() / "evidence" / "v3" / repo.repo_id(root) / worktree_key(root)
    _require(".." not in path.parts and not any(_is_link(p) for p in (path, *path.parents)))
    _require(not path.resolve().is_relative_to(Path(root).resolve()))
    return path


def _publish(folder, name, data):
    """Atomic no-replace publication. A crash can leave a pending file."""
    raw = json.dumps(data, sort_keys=True, allow_nan=False).encode()
    _require(len(raw) <= LIMIT and not _is_link(folder))
    tmp = folder / (name + ".pending")
    with tmp.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if os.name == "nt":
        os.rename(tmp, folder / name)  # Windows refuses an existing destination.
    else:
        os.link(tmp, folder / name)
        tmp.unlink()


def _unique(items):
    obj = dict(items)
    _require(len(obj) == len(items))
    return obj


def _read(path):
    st = path.lstat()
    _require(not _is_link(path) and stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= LIMIT)
    with path.open("rb") as f:
        raw = f.read(LIMIT + 1)
    _require(len(raw) <= LIMIT)
    value = json.loads(raw, object_pairs_hook=_unique)
    _require(isinstance(value, dict))
    return value


def _validate_snapshot(s):
    ids = ("base", "head", "checkout", "tree", "tip")
    hashes = ("engine", "policy", "scripts", "physical")
    flags = ("staged", "unstaged", "untracked")
    labels = ("version", "platform", "branch")
    _require(isinstance(s, dict) and set(s) == set(ids + hashes + flags + labels) |
             {"clone", "worktree", "tip_source", "policy_source", "policy_comparison"})
    _require(s["tip_source"] in ("base", "environment"))
    _require(s["tip_source"] != "base" or s["tip"] == s["base"])
    _require(all(SHA.fullmatch(s[k]) for k in ids))
    _require(all(re.fullmatch("[0-9a-f]{64}", s[k]) for k in hashes))
    _require(all(re.fullmatch("[0-9a-f]{16}", s[k]) for k in ("clone", "worktree")))
    _require(all(type(s[k]) is bool for k in flags))
    _require(all(isinstance(s[k], str) and s[k].isprintable() and len(s[k]) <= 512 for k in labels))
    _require(s["policy_source"] == SOURCE and s["policy_comparison"] in ("same", "different", "unknown"))


def _start(folder):
    _require(SLOT.fullmatch(folder.name) and not _is_link(folder))
    start = _read(folder / "start.json")
    _require(set(start) == {"schema", "run", "sequence", "check", "started", "before", "remote"})
    _require(type(start["schema"]) is int and start["schema"] == 3 and start["check"] == "ci")
    _require(type(start["sequence"]) is int and 0 < start["sequence"] < 2**64)
    _require(RUN.fullmatch(start["run"]) and start["run"][:16] == folder.name)
    _require(int(folder.name, 16) == start["sequence"])
    _timestamp(start["started"])
    ref = start["remote"]
    _require(ref is None or (isinstance(ref, str) and ref.startswith("refs/remotes/")
                             and len(ref) <= 512 and ref.isprintable()))
    _validate_snapshot(start["before"])
    _require(start["before"]["tip"] == start["before"]["base"])
    return start


def _reserve(directory):
    # The scan is a hint. Only exclusive creation of the numeric slot reserves it.
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    previous = 0
    for folder in directory.iterdir():
        _require(SLOT.fullmatch(folder.name))
        previous = max(previous, int(folder.name, 16))
    sequence = previous + 1
    while sequence < 2**64:
        folder = directory / f"{sequence:016x}"
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            sequence += 1
        else:
            return folder, sequence
    raise EvidenceUnavailable("Evidence sequence exhausted.")


def _load(directory, run):
    if run == "latest":
        # Do not skip a broken or incomplete attempt to recover a green result.
        starts = [_start(p) for p in directory.iterdir()]
        _require(starts)
        start = max(starts, key=lambda s: s["sequence"])
    else:
        _require(RUN.fullmatch(run))
        start = _start(directory / run[:16])
        _require(start["run"] == run)
    folder = directory / start["run"][:16]
    files = {p.name for p in folder.iterdir()}
    if files in ({"start.json"}, {"start.json", "result.json.pending"}):
        return start, None
    _require(files == {"start.json", "result.json"})
    result = _read(folder / "result.json")
    if run == "latest":
        # A later attempt may have reserved its slot before this result was published.
        # Count even empty slots. Fixed-width hex names sort in reservation order.
        newest = max(p.name for p in directory.iterdir())
        if newest != folder.name:
            raise EvidenceUnavailable("Latest attempt changed during inspection. Check again.")
    _require(set(result) == set(start) | {"finished", "elapsed_ms", "exit", "project", "project_exit", "after"})
    _require(type(result["schema"]) is int and type(result["sequence"]) is int)
    _require(all(result[k] == v for k, v in start.items()))
    _validate_snapshot(result["before"])
    if result["after"] is not None:
        _validate_snapshot(result["after"])
    _require(_timestamp(result["finished"]) >= _timestamp(start["started"]))
    _require(type(result["elapsed_ms"]) is int and result["elapsed_ms"] >= 0)
    code, project, status = result["exit"], result["project"], result["project_exit"]
    _require(code is None or (type(code) is int and code in (0, 1, 2)))
    _require(project in ("absent", "not-run", "timeout", "launch-error", "exited"))
    _require(type(status) is int if project == "exited" else status is None)
    if code == 0:
        _require(project == "absent" or (project == "exited" and status == 0))
    return start, result


def _assessment(start, result, current, branch, remote_state, snapshot_error=None):
    before = start["before"]
    after = result and result["after"]
    code = result and result["exit"]
    reasons = []
    if result is None:
        reasons.append("incomplete attempt")
    elif code is None:
        reasons.append("checker raised, no observed exit")
    if after is None or current is None:
        reasons.append(snapshot_error or "snapshot unavailable")
    if after and before != after:
        reasons.append("inputs changed during check")
    if any(s and (s["staged"] or s["unstaged"] or s["untracked"]) for s in (before, after, current)):
        reasons.append("dirty checkout")
    if before["policy_comparison"] == "unknown":
        reasons.append("policy comparison unavailable")
    if before["checkout"] != before["head"] or not before["branch"]:
        reasons.append("invalid original checkout")
    if remote_state == "missing":
        reasons.append("remote-tracking ref unavailable, fetch and recheck")
    verdict = "unverified" if reasons else "current local pass"
    if current:
        observed = dict(before, exit=code)
        claim = compare(observed, current["base"], current["head"])
        changed = sorted(k for k in current if current[k] != before[k])
        if current["branch"] != branch or before["branch"] != branch:
            changed.append("requested branch")
        if changed or claim == "stale":
            reasons.append("changed: " + ", ".join(changed))
            if verdict != "unverified":
                verdict = "stale"
    if remote_state == "moved":
        reasons.append("remote-tracking ref moved, fetch and recheck")
        if verdict != "unverified":
            verdict = "stale"
    if code is not None and code != 0:
        verdict = "failed"
    return dict(verdict=verdict, reasons=reasons)


def _remote_state(root, start):
    if start["remote"]:
        try:
            if (_remote(root, start["remote"]) != start["remote"] or
                    _resolve(root, start["remote"]) != start["before"]["base"]):
                return "moved"
        except ERRORS:
            return "missing"
    return "ok"


def _display(start, result, assessment, as_json):
    before = start["before"]
    if as_json:
        print(json.dumps(dict(local_advisory=True, policy_source=SOURCE, tip_source=before["tip_source"],
                              policy_comparison=before["policy_comparison"],
                              **(result or start), **assessment)))
        return
    code = result and result["exit"]
    print(f"Local advisory only (not trusted CI) | {start['run']} | {assessment['verdict']} | "
          f"check exit {code if code is not None else 'unknown'}")
    print(f"base {before['base']}  head {before['head']}")
    print(f"policy {before['policy_source']} | tip_source={before['tip_source']} | "
          f".hallgoose vs tip {before['tip']}: {before['policy_comparison']}")
    if before["policy_comparison"] == "different":
        print("WARNING: candidate policy tree differs from the base tip.")
    if result:
        suffix = "" if result["project_exit"] is None else f" (exit {result['project_exit']})"
        print(f"project rules: {result['project']}{suffix}")
    for reason in assessment["reasons"]:
        print("  " + reason)


@G.evidence_git()
def record(base, head, branch):
    try:
        root = _evidence_root()
        b, h = _resolve(root, base), _resolve(root, head)
        if os.environ.get("HALLGOOSE_CI_BASE_SHA", b) != b:
            print("Recording requires HALLGOOSE_CI_BASE_SHA to be unset or equal to the full "
                  "resolved --base SHA. Check did not run.")
            return 2
        before = _snapshot(root, b, h)
        if not branch or branch != before["branch"] or before["checkout"] != h:
            print("Recording requires an attached HEAD matching --head and --branch.")
            return 2
        remote = _remote(root, base)
        _validate_snapshot(before)
        folder, sequence = _reserve(_directory(root))
        run = folder.name + uuid.uuid4().hex[-16:]
        start = dict(schema=3, run=run, sequence=sequence, check="ci", started=_utc(), before=before, remote=remote)
        _publish(folder, "start.json", start)
    except (EvidenceUnavailable, G.EvidenceOverride) as exc:
        print(f"{exc} Check did not run.")
        return 2
    except ERRORS as exc:
        print(f"Evidence preflight or start failed ({type(exc).__name__}). Check did not run.")
        return 2

    print(f"Local check started: {run}", flush=True)
    observation = dict(project="not-run", project_exit=None)
    tick = time.monotonic_ns()
    try:
        code = checks.ci(b, h, branch, repo=root, observation=observation)
        _require(type(code) is int and code in (0, 1, 2))
    except Exception as exc:
        # KeyboardInterrupt is intentionally not caught. Keep only the start.
        print(f"Check raised {type(exc).__name__}. No observed exit.")
        code = None
    elapsed = (time.monotonic_ns() - tick) // 1_000_000
    finished = _utc()
    try:
        _history(root)
        after = _snapshot(root, _resolve(root, base), _resolve(root, head))
    except EvidenceUnavailable as exc:
        print(exc)
        after = None
    except ERRORS:
        after = None
    result = dict(start, after=after, exit=code, finished=finished, elapsed_ms=elapsed, **observation)
    try:
        if _timestamp(finished) < _timestamp(start["started"]):
            print("Clock moved backwards. Leaving the start incomplete.")
            raise ValueError("invalid completion time")
        _require(folder.parent == _directory(root) and _start(folder) == start)
        _publish(folder, "result.json", result)
    except ERRORS as exc:
        status = code if code is not None else "unknown"
        print(f"Local check exit {status}. Completion not saved ({type(exc).__name__}). Run {run} unverified.")
        return 2 if code is None else code or 3
    assessment = _assessment(start, result, after, branch, _remote_state(root, start))
    _display(start, result, assessment, False)
    return 2 if code is None else code


@G.evidence_git()
def show(run, base, head, branch, as_json):
    try:
        root = _evidence_root()
        start, result = _load(_directory(root), run)
    except ERRORS as exc:
        msg = (str(exc) if isinstance(exc, (EvidenceUnavailable, G.EvidenceOverride))
               else "Missing, invalid or conflicting local evidence.")
        if as_json:
            print(json.dumps(dict(local_advisory=True, verdict="unverified", reasons=[msg])))
        else:
            print("Local advisory only | unverified | " + msg)
        return 1
    # A bad comparison base prevents a freshness claim but cannot erase an observed failure.
    snapshot_error = None
    try:
        _base_ref(root, base)
        current = _snapshot(root, _resolve(root, base), _resolve(root, head))
    except ERRORS as exc:
        current = None
        if isinstance(exc, EvidenceUnavailable):
            snapshot_error = str(exc)
    assessment = _assessment(start, result, current, branch, _remote_state(root, start), snapshot_error)
    _display(start, result, assessment, as_json)
    return 0 if assessment["verdict"] == "current local pass" else 1
