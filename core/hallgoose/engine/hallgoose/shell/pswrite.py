"""PowerShell, .NET, archive, link and launcher analysis, ported from rev 6.1.

check(cmd) returns directives in order:
  ("DENY", rule, message)
  ("CHECK_TMP", label, target)     the target may only be a scratch location
  ("CHECK_SCOPE", label, target)   the target is checked like a file write
A DENY is always the last directive.
"""

from __future__ import annotations

import collections
import os
import posixpath
import re

from . import gitnorm

WRAPPERS = {"env", "command", "exec", "nohup", "time", "nice", "ionice",
            "stdbuf", "timeout", "builtin", "caffeinate", "chronic", "busybox"}
CONTROL_FLOW = {"if", "then", "else", "elif", "while", "until", "do", "!"}
_COMPOUND_KW = {"if", "while", "until", "for", "case", "select"}
_BASH_ARRAY_LHS = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=$")
_CHMOD_MODE = re.compile(
    r"^(?:0*[0-7]{3,4}|[ugoa]*(?:[-+][rwxXstugo]+|=[rwxXstugo]*)+(?:,[ugoa]*(?:[-+][rwxXstugo]+|=[rwxXstugo]*)+)*)$"
)
_CHMOD_DASH_MODE = re.compile(r"^-[rwxXstugo]+$")
_MAX_STMT_SEQS = 64
_MAX_STMT_QUEUE = 256

CONTENT_WRITERS = {"set-content", "sc", "add-content", "ac", "clear-content", "clc", "truncate",
                   "out-file", "tee-object", "export-csv", "export-clixml"}
SCOPE_MUTATORS = {"new-item", "ni", "set-item", "si", "set-itemproperty", "sp",
                  "copy-item", "copy", "cpi", "move-item", "move", "mi",
                  "remove-item", "del", "ri", "erase", "rd", "rmdir", "unlink", "shred",
                  "rename-item", "ren", "rni", "touch", "mkdir", "md"}
PS_ALIAS_MUTATORS = {"cp", "mv", "rm"}
WEB_FETCHERS = {"invoke-webrequest", "iwr", "invoke-restmethod", "irm",
                "curl", "curl.exe", "wget", "wget.exe"}
PATH_FLAGS = {"-path", "-literalpath", "-filepath", "-destination", "-destinationpath", "-newname", "-name"}
VALUE_FLAGS = {"-value", "-encoding", "-itemtype", "-type", "-filter", "-include", "-exclude",
               "-width", "-inputobject", "-credential", "-stream", "-delimiter", "-depth",
               "-variable", "-whatif",
               "-s", "--size", "-m", "--mode", "-t", "-d", "-r", "--date", "--reference"}
LINK_TYPES = {"hardlink", "junction", "symboliclink"}
READ_ONLY = {"grep", "egrep", "fgrep", "rg", "cat", "head", "tail", "wc", "ls", "file",
             "stat", "echo", "sha256sum", "sha1sum", "md5sum", "du", "basename", "dirname", "printf"}
LAUNCHERS = {"start", "conhost", "forfiles", "schtasks", "at", "wscript", "cscript",
             "mshta", "rundll32", "regsvr32", "wmic", "runas", "explorer", "msbuild",
             "installutil", "regasm", "regsvcs", "sc", "pcalua", "syncappvpublishingserver",
             "invoke-cimmethod", "invoke-wmimethod", "register-scheduledtask",
             "new-scheduledtask", "new-scheduledtaskaction", "new-service",
             "register-objectevent", "register-engineevent", "register-wmievent"}
INTERPRETERS = re.compile(r"^(python[0-9.]*|py|node|nodejs|deno|bun|perl|ruby|php|ts-node|tsx|bash|sh|zsh|dash|ksh|fish|ash|cmd|pwsh|powershell)(\.exe)?$")
_WRAPPER_VAL_OPTS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "exec": frozenset({"-a"}), "stdbuf": frozenset({"-i", "-o", "-e"}),
    "nice": frozenset({"-n", "--adjustment"}), "ionice": frozenset({"-c", "-n", "-p", "-P", "-u"}),
}
_STDIN_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish", "ash"})
_STDIN_NODE = frozenset({"node", "nodejs", "tsx", "ts-node"})
_STDIN_PYTHON = re.compile(r"^(python[0-9.]*|py)$")
_STDIN_TARGETS = frozenset({"", "-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
_STDIN_OPT_VALS = {
    "shell": frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}), "python": frozenset({"-W", "-X"}),
    "node": frozenset({"-r", "--require", "--import", "--loader", "--env-file", "--input-type", "-C", "--conditions", "--tsconfig", "-P", "--project"}),
    "perl": frozenset({"-I"}), "ruby": frozenset({"-I", "-r"}), "php": frozenset({"-c", "-d"}),
}
_STDIN_BUNDLE_VAL = {
    "shell": re.compile(r"^[+-][A-Za-z]+[oO]$"), "python": re.compile(r"^-[A-Za-z]+[WX]$"),
    "perl": re.compile(r"^-[A-Za-z]+I$"), "ruby": re.compile(r"^-[A-Za-z]+[Ir]$"), "php": re.compile(r"^-[A-Za-z]+[cd]$"),
}
_STDIN_INFO_FLAGS = {
    "shell": frozenset({"--version", "--help"}), "python": frozenset({"-V", "--version", "-h", "--help"}),
    "node": frozenset({"-v", "--version", "-h", "--help", "--test"}), "perl": frozenset({"-v", "-V", "--version", "-h", "--help"}),
    "ruby": frozenset({"--version", "-h", "--help"}), "php": frozenset({"-v", "--version", "-h", "--help", "-l"}),
}
_DENO_ENV, _DENO_INFO = frozenset({"--env-file"}), frozenset({"-v", "-V", "--version", "-h", "--help"})
_REDIR = re.compile(r"^((?:[0-9]+|[*&])?(?:>>|>\||>))(&(?:[0-9]+|-))?")

USE_TOOLS = "use the file tools (they are path-checked)"


class _Stop(Exception):
    pass


def tokenize_stmts(s: str):
    res = _tokenize_stmts(s)
    return None if res is None else [st for st, _ in res]


def _tokenize_stmts(s: str):
    stmts, cur = [], []
    paren_depth, after_pipe, cur_piped, pipe_chain_start = 0, False, False, 0
    seen_case, in_dbracket = False, False

    def emit(reset_pipe: bool):
        nonlocal cur, after_pipe, cur_piped, pipe_chain_start
        if cur:
            stmts.append([cur, cur_piped])
            cur = []
        if reset_pipe:
            after_pipe, pipe_chain_start = False, len(stmts)

    def add(tok):
        nonlocal cur_piped, pipe_chain_start, seen_case, in_dbracket
        if tok == ("WORD", "case"):
            seen_case = True
        elif tok == ("WORD", "[[") and (not cur or (cur[-1][0] == "WORD" and cur[-1][1] in CONTROL_FLOW)):
            in_dbracket = True
        elif tok == ("WORD", "]]"):
            in_dbracket = False
        if not cur:
            cur_piped = after_pipe
            if not after_pipe:
                pipe_chain_start = len(stmts)
        cur.append(tok)

    def _is_dbracket_end(pos: int) -> bool:
        return in_dbracket and s[pos:pos + 2] == "]]" and (
            pos + 2 == n or s[pos + 2].isspace() or s[pos + 2] in ";|&\r\n(){}<>"
        )

    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in "\r\n;{}":
            if after_pipe and ((c in "\r\n" and not cur) or (c == "{" and all(k == "WORD" and v in ("!", "time") for k, v in cur))):
                if c == "{":
                    cur = []
                i += 1
                continue
            if c == ";":
                in_dbracket = False
            emit(True)
            i += 1
            continue
        if not in_dbracket and s[i:i + 2] == "|&":
            emit(False)
            after_pipe = True
            i += 2
            continue
        if s[i:i + 2] in ("&&", "||", "$(") or (not in_dbracket and s[i:i + 2] == "@("):
            if s[i:i + 2] in ("$(", "@("):
                paren_depth += 1
            emit(True)
            i += 2
            continue
        if not in_dbracket and c == "|":
            emit(False)
            after_pipe = True
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        if _is_dbracket_end(i):
            add(("WORD", "]]"))
            i += 2
            continue
        if not in_dbracket and c == "(":
            paren_depth += 1
            add(("OP", c))
            i += 1
            continue
        if not in_dbracket and c == ")":
            if paren_depth > 0:
                paren_depth -= 1
            elif seen_case:
                cur_piped = False
                if ("WORD", "case") not in cur:
                    c_idx = next((k for k in range(len(stmts) - 1, pipe_chain_start - 1, -1) if ("WORD", "case") in stmts[k][0]), pipe_chain_start)
                    for k in range(c_idx, len(stmts)):
                        stmts[k][1] = False
            add(("OP", c))
            i += 1
            continue
        m = _REDIR.match(s[i:])
        if m:
            add(("REDIR", m.group(0)))
            i += len(m.group(0))
            continue
        if c == "<":
            if s[i:i + 2] == "<&":
                add(("RIN", "<&"))
                i += 2
                continue
            j = i
            while j < n and s[j] == "<":
                j += 1
            if j < n and s[j] == "-":
                j += 1
            add(("RIN", s[i:j]))
            i = j
            continue
        if c == "&":
            if (not cur or cur[-1] == ("OP", "(") or cur[-1][0] == "ASSIGN"
                    or (cur[-1][0] == "WORD" and cur[-1][1] in CONTROL_FLOW)):
                add(("WORD", "&"))
            else:
                emit(True)
            i += 1
            continue
        if (not cur or cur[-1] in (("OP", "("), ("OP", ")")) or cur[-1][0] == "ASSIGN"
                or (cur[-1][0] == "WORD" and cur[-1][1] in CONTROL_FLOW)):
            m_ps = gitnorm.PS_ASSIGN_PREFIX.match(s[i:])
            if m_ps:
                add(("ASSIGN", m_ps.group(0)))
                i += len(m_ps.group(0))
                continue
        start = i
        buf = []
        was_quoted = False
        has_unquoted = False
        stops = ";&\r\n{}<>" if in_dbracket else ";|&\r\n(){}<>"
        while i < n and not s[i].isspace() and s[i] not in stops:
            if s[i:i + 2] == "$(" or (not in_dbracket and s[i:i + 2] == "@(") or _is_dbracket_end(i):
                break
            if s[i] in ("\\", "`") and i + 1 < n and s[i + 1] in (s[i], "|"):
                has_unquoted = True
                buf.append(s[i:i + 2])
                i += 2
                continue
            if s[i] in ("'", '"'):
                was_quoted = True
                q = s[i]
                i += 1
                while i < n:
                    ch = s[i]
                    if q == '"' and ch == "\\" and i + 1 < n and s[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    if ch == q:
                        i += 1
                        break
                    buf.append(ch)
                    i += 1
                else:
                    return None
                continue
            has_unquoted = True
            buf.append(s[i])
            i += 1
        if buf or was_quoted:
            add(("QWORD" if (was_quoted and not has_unquoted) else "WORD", "".join(buf)))
        elif i == start:
            add(("WORD", s[i]))
            i += 1
    emit(False)
    return stmts


def is_unresolved(val: str) -> bool:
    if not val:
        return True
    low = val.lower()
    if low in ("$null", "${null}"):
        return False
    return "$" in val or "`" in val or "*?" in val


def _base(word: str) -> str:
    return re.split(r"[\\/]", word.lower())[-1]


def _is_plain_rel_script(raw: str) -> bool:
    if "/" not in raw and "\\" not in raw:
        return False
    if raw.startswith(("/", "\\", "~")) or re.match(r"^[A-Za-z]:", raw):
        return False
    if "$" in raw or "`" in raw:
        return False
    return ".." not in re.split(r"[\\/]", raw)


def _expand_paths(plist):
    out = []
    for p in plist:
        for part in p.split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def check(cmd: str, *, check_piped: bool = False) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []

    def deny(rule, msg):
        out.append(("DENY", rule, msg))
        raise _Stop

    def scope(label, target):
        out.append(("CHECK_SCOPE", label, target))

    def tmp_only(label, target):
        out.append(("CHECK_TMP", label, target))

    stmts = _tokenize_stmts(cmd)
    if stmts is None:
        return [("DENY", "parse-error", "the command could not be safely parsed (unbalanced quoting); rephrase it plainly.")]
    try:
        for stmt, piped in stmts:
            _check_stmt(stmt, cmd, deny, scope, tmp_only, piped=piped, check_piped=check_piped)
    except _Stop:
        pass
    return out


def _extract_embedded_seqs(raw_seq, limit: int):
    """Yield up to limit+1 embedded command sequences in O(N) time: subshells/grouped
    expressions '(...)', Bash case-arm ')' tails, and function-header 'name()' tails."""
    n = len(raw_seq)
    # Single O(N) pass to pair every '(' with its matching ')' and locate first unmatched ')'.
    match_close: dict[int, int] = {}
    stack: list[int] = []
    first_unmatched_rparen = -1
    for idx, tok in enumerate(raw_seq):
        if tok == ("OP", "("):
            stack.append(idx)
        elif tok == ("OP", ")"):
            if stack:
                match_close[stack.pop()] = idx
            elif first_unmatched_rparen == -1:
                first_unmatched_rparen = idx

    yielded = 0

    def _can_emit():
        nonlocal yielded
        yielded += 1
        return yielded <= limit

    # 1. Subshell / grouped expressions '(...)' (skipping Bash name=( arrays and $obj.Method( calls)
    for i, tok in enumerate(raw_seq):
        if tok != ("OP", "("):
            continue
        if i > 0 and raw_seq[i - 1][0] == "WORD":
            prev = raw_seq[i - 1][1]
            if _BASH_ARRAY_LHS.match(prev):
                continue
            if prev.startswith(("$", "[")) and "." in prev and "/" not in prev and "\\" not in prev:
                continue
        close = match_close.get(i, n)
        inner = raw_seq[i + 1:close]
        if any(k != "OP" for k, _ in inner):
            yield inner
            if not _can_emit():
                return

    # 2. Case-arm tails: `case x in pat) CMD`, `case x in (pat) CMD`, `pat) CMD`, `(pat) CMD`
    #    and function-header tails: `f() CMD`, `function f() CMD`.
    if raw_seq[0] == ("WORD", "case"):
        in_idx = next((idx for idx, t in enumerate(raw_seq) if t == ("WORD", "in")), 0)
        for idx in range(in_idx + 1, n):
            if raw_seq[idx] == ("OP", ")"):
                if idx + 1 < n:
                    yield raw_seq[idx + 1:]
                break
        return

    # Empty function header `name() CMD` or `function name() CMD`
    fn_off = 1 if (n >= 4 and raw_seq[0] == ("WORD", "function") and raw_seq[1][0] == "WORD") else 0
    if (fn_off + 3 < n and raw_seq[fn_off][0] == "WORD"
            and raw_seq[fn_off + 1] == ("OP", "(") and raw_seq[fn_off + 2] == ("OP", ")")):
        yield raw_seq[fn_off + 3:]
        if not _can_emit():
            return

    # Leading `(pat) CMD` case arm (avoiding PowerShell `(expr).Prop` or `(expr) -op`)
    if raw_seq[0] == ("OP", "("):
        close = match_close.get(0, -1)
        if close >= 0 and close + 1 < n and raw_seq[close + 1][0] == "WORD" and not raw_seq[close + 1][1].startswith((".", "-")):
            yield raw_seq[close + 1:]
            if not _can_emit():
                return

    # Unmatched ')' (e.g. `1) CMD` or `a|1) CMD` where `|` split the statement)
    if first_unmatched_rparen >= 0 and first_unmatched_rparen + 1 < n:
        yield raw_seq[first_unmatched_rparen + 1:]


def _check_stmt(stmt, raw_cmd, deny, scope, tmp_only, *, piped=False, check_piped=False):
    raw_seq = []
    skip_next = False
    has_rin = any(k == "RIN" for k, _ in stmt)
    for kind, val in stmt:
        if skip_next:
            skip_next = False
            continue
        if kind == "RIN":
            skip_next = True
            continue
        if kind == "REDIR":
            if not re.search(r"&(?:\d+|-)$", val):
                skip_next = True
            continue
        raw_seq.append((kind, val))
    if not raw_seq:
        return

    for idx, (kind, val) in enumerate(raw_seq):
        if kind != "WORD":
            continue
        if re.search(r"\[(?:system\.management\.automation\.)?scriptblock\]::create\b", val, re.I):
            deny("ps-dynamic-invoke", "PowerShell [scriptblock]::Create dynamic invocation is not allowed for any agent.")
        if re.search(r"\[(?:wmiclass|wmi|ciminstance|system\.management\.managementclass)\]", val, re.I):
            deny("wmi", "WMI/CIM objects can start processes outside inspection; not allowed for any agent.")
        if re.search(r"\[(?:system\.)?reflection\.assembly\]::load", val, re.I):
            deny("assembly-load", "loading .NET assemblies is not allowed for any agent.")
        if re.search(r"\$executioncontext\.invokecommand\b", val, re.I):
            deny("ps-dynamic-invoke", "PowerShell $ExecutionContext.InvokeCommand dynamic invocation is not allowed for any agent.")
        nxt_is_lparen = idx + 1 < len(raw_seq) and raw_seq[idx + 1] == ("OP", "(")
        if nxt_is_lparen and re.search(r"\.invoke$", val, re.I):
            deny("ps-dynamic-invoke", "PowerShell .Invoke(...) dynamic invocation is not allowed for any agent.")
        if nxt_is_lparen and re.search(r"\.(?:delete|moveto|copyto|replace)$", val, re.I):
            deny("dotnet-file-mutation", f".NET object file mutation method '{val}(...)' is not allowed; {USE_TOOLS}.")
        if re.search(r"\[(?:system\.)?io\.file\]::(?:write|append|create|copy|move|delete|replace)", val, re.I):
            deny("dotnet-file-mutation", f".NET [IO.File] write/mutation call is not allowed; {USE_TOOLS}.")
        if re.search(r"\[(?:system\.)?io\.directory\]::", val, re.I):
            deny("dotnet-file-mutation", f".NET [IO.Directory]::* call is not allowed; {USE_TOOLS}.")
        if re.search(r"\[(?:system\.)?io\.(?:fileinfo|directoryinfo|streamwriter|filestream)\]", val, re.I):
            deny("dotnet-file-mutation", f".NET [IO.FileInfo/DirectoryInfo/StreamWriter/FileStream] mutation is not allowed; {USE_TOOLS}.")

    queue = collections.deque([(raw_seq, piped)])
    seen: set[tuple] = set()
    while queue:
        cur, cur_piped = queue.popleft()
        key = (tuple(cur), cur_piped)
        if key in seen:
            continue
        if len(seen) >= _MAX_STMT_SEQS:
            deny("command-complexity", "command has too many nested or grouped sub-expressions to inspect safely; split it into separate commands.")
        seen.add(key)
        _check_seq(cur, has_rin, raw_cmd, deny, scope, tmp_only, piped=cur_piped, check_piped=check_piped)
        rem = _MAX_STMT_QUEUE - len(queue)
        for sub_seq in _extract_embedded_seqs(cur, rem + 1):
            if not sub_seq:
                continue
            if (tuple(sub_seq), False) in seen:
                continue
            if len(queue) >= _MAX_STMT_QUEUE:
                deny("command-complexity", "command has too many nested or grouped sub-expressions to inspect safely; split it into separate commands.")
            queue.append((sub_seq, False))


def _parse_head(raw_seq, *, skip_cmd_lookup: bool = False):
    cleaned = [(k, v) for (k, v) in raw_seq if k != "OP"]
    if not cleaned:
        return None, None, []
    idx0 = 0
    assigned = False
    while idx0 < len(cleaned):
        hk, hv = cleaned[idx0]
        hb = _base(hv)
        if hk == "WORD" and hv in ("&", "."):
            idx0 += 1
            assigned = False
            continue
        if hk == "ASSIGN":
            idx0 += 1
            assigned = True
            continue
        if hk == "WORD" and hv in CONTROL_FLOW:
            idx0 += 1
            continue
        if hk == "WORD" and hv == "coproc":
            idx0 += 1
            if (idx0 + 1 < len(cleaned) and cleaned[idx0 + 1][0] == "WORD"
                    and cleaned[idx0 + 1][1] in _COMPOUND_KW):
                idx0 += 1
            continue
        if hk == "WORD" and hv == "function":
            if (idx0 + 2 < len(cleaned) and cleaned[idx0 + 2][0] == "WORD"
                    and cleaned[idx0 + 2][1] in _COMPOUND_KW):
                idx0 += 2
                continue
        if hk == "WORD" and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", hv):
            idx0 += 1
            continue
        hb_noexe = hb[:-4] if hb.endswith(".exe") else hb
        hv_unesc = _base(re.sub(r"[`\\]", "", hv).lower()) if (hk == "WORD" and ("`" in hv or "\\" in hv)) else ""
        hv_unesc_noexe = hv_unesc[:-4] if hv_unesc.endswith(".exe") else hv_unesc
        wname = hb_noexe if hb_noexe in WRAPPERS else (hv_unesc_noexe if hv_unesc_noexe in WRAPPERS and re.fullmatch(r"[a-z][a-z0-9_.-]*", hv_unesc_noexe) else "")
        if wname:
            if skip_cmd_lookup and wname == "command":
                is_lookup = False
                for _, wv in cleaned[idx0 + 1:]:
                    if wv == "--" or not wv.startswith("-"):
                        break
                    if re.match(r"^-[A-Za-z]*[vV][A-Za-z]*$", wv):
                        is_lookup = True
                        break
                if is_lookup:
                    break
            val_opts = _WRAPPER_VAL_OPTS.get(wname, ())
            idx0 += 1
            while idx0 < len(cleaned):
                wv = cleaned[idx0][1]
                if wv in val_opts:
                    idx0 += 2
                    continue
                if wv.startswith("-") or "=" in wv or re.match(r"^[0-9]+(\.[0-9]+)?[smhd]?$", wv):
                    idx0 += 1
                    continue
                break
            continue
        break
    if idx0 >= len(cleaned) or (assigned and cleaned[idx0][0] == "QWORD"):
        return None, None, []
    return cleaned[idx0][0], cleaned[idx0][1], cleaned[idx0 + 1:]


def _is_stdin_target(p: str | None) -> bool:
    return p is not None and (posixpath.normpath(p) if p.startswith("/") else p) in _STDIN_TARGETS


def _first_pos(vals: list[str], opt_vals: frozenset[str], info: frozenset[str], kind: str = "") -> tuple[int, str | None]:
    i, bval = 0, _STDIN_BUNDLE_VAL.get(kind)
    while i < len(vals):
        a = vals[i]
        if a == "--":
            return i + 1, vals[i + 1] if i + 1 < len(vals) else ""
        if a in info or (kind == "python" and a.startswith("-m")):
            return i, None
        if kind == "shell" and re.match(r"^-[A-Za-z]*s[A-Za-z]*$", a):
            return i, ""
        if a in opt_vals or (bval and bval.match(a)):
            i += 2
        elif (a.startswith("-") or (kind == "shell" and a.startswith("+"))) and a != "-":
            i += 1
        else:
            return i, a
    return i, ""


def _needs_stdin_script(head_base: str, args) -> bool:
    hb, vals = re.sub(r"\.(?:exe|cmd|bat)$", "", head_base), [a for _, a in args]
    if hb == "cmd":
        return vals != ["/?"]
    if hb in ("deno", "bun"):
        i, sub = _first_pos(vals, _DENO_ENV, _DENO_INFO)
        if sub is None:
            return False
        if sub in ("repl", "eval") or _is_stdin_target(sub):
            return True
        return sub == "run" and _is_stdin_target(_first_pos(vals[i + 1:], _DENO_ENV, frozenset())[1])
    kind = ("shell" if hb in _STDIN_SHELLS else "python" if _STDIN_PYTHON.match(hb)
            else "node" if hb in _STDIN_NODE else hb if hb in ("perl", "ruby", "php") else "")
    if not kind or (kind == "shell" and vals == ["-n"]):
        return False
    return _is_stdin_target(_first_pos(vals, _STDIN_OPT_VALS[kind], _STDIN_INFO_FLAGS[kind], kind)[1])


def _check_seq(raw_seq, has_rin, raw_cmd, deny, scope, tmp_only, *, piped=False, check_piped=False):
    # Check `& (...)`, `. (...)`, `& $var`, `. $var` even after leading control-flow prefixes.
    ri = 0
    while ri < len(raw_seq):
        rk, rv = raw_seq[ri]
        if rk == "OP" and rv in ("(", ")"):
            ri += 1
            continue
        if rk == "ASSIGN":
            ri += 1
            continue
        if rk == "WORD" and rv in CONTROL_FLOW:
            ri += 1
            continue
        if rk == "WORD" and rv == "coproc":
            ri += 1
            if ri + 1 < len(raw_seq) and raw_seq[ri + 1][0] == "WORD" and raw_seq[ri + 1][1] in _COMPOUND_KW:
                ri += 1
            continue
        break
    if ri + 1 < len(raw_seq) and raw_seq[ri][0] == "WORD" and raw_seq[ri][1] in ("&", "."):
        nk, nv = raw_seq[ri + 1]
        if (nk == "OP" and nv == "(") or (nk == "WORD" and nv.startswith("$")):
            deny("ps-dynamic-invoke", f"dynamic invocation '{raw_seq[ri][1]} {nv}...' is not allowed for any agent; invoke commands by literal name.")

    head_kind, head_raw, args = _parse_head(raw_seq)
    if head_kind is None:
        return
    if head_kind == "WORD" and len(head_raw) > 1 and head_raw[0] in "&." and head_raw[1] not in "\\/.":
        if head_raw[1] == "$":
            deny("ps-dynamic-invoke", f"dynamic invocation '{head_raw}...' is not allowed for any agent; invoke commands by literal name.")
        head_raw = head_raw[1:]

    _check_head(head_raw, args, has_rin, raw_cmd, deny, scope, tmp_only)
    if head_kind == "WORD" and ("`" in head_raw or "\\" in head_raw):
        unesc = re.sub(r"[`\\]", "", head_raw)
        if unesc != head_raw and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", unesc):
            _check_head(unesc, args, has_rin, raw_cmd, deny, scope, tmp_only)
    if check_piped and piped:
        p_seq = raw_seq[:raw_seq.index(("OP", ")"))] if ("OP", ")") in raw_seq else raw_seq
        pk, ph, pa = _parse_head(p_seq, skip_cmd_lookup=True)
        if pk is None:
            return
        p_head = ph[1:] if (pk == "WORD" and len(ph) > 1 and ph[0] in "&." and ph[1] not in "\\/.") else ph
        for cand in (p_head, re.sub(r"[`\\]", "", p_head) if ("`" in p_head or "\\" in p_head) else p_head):
            if _needs_stdin_script(_base(cand.lower()), pa):
                deny("stdin-script", f"piping a script into '{cand}' evades inspection; run the command directly instead.")


def _check_head(head_raw, args, has_rin, raw_cmd, deny, scope, tmp_only):
    head = head_raw.lower()
    head_base = _base(head)

    if head_base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        deny("nested-shell", "nested powershell/pwsh (any form, including -File) is not allowed for any agent; run commands directly in this shell.")
    if head_base in ("bash", "bash.exe", "sh", "sh.exe", "zsh", "dash", "ksh", "fish", "ash"):
        for _, a in args:
            if re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a):
                deny("nested-shell", f"nested shell '{head_base} -c' evades inspection for any agent; run the command directly.")
            if not a.startswith("-"):
                break
    if head_base in ("wsl", "wsl.exe", "wslg", "wslg.exe"):
        deny("wsl", "wsl runs commands in another environment that these hooks cannot inspect; not allowed for any agent.")
    if re.match(r"^(python[0-9.]*|py)(\.exe)?$", head_base):
        for _, a in args:
            if a in ("-c", "-"):
                deny("inline-interpreter", f"inline python (-c or a script on stdin) is not allowed for any agent; {USE_TOOLS}.")
    if has_rin and INTERPRETERS.match(head_base):
        deny("stdin-script", "feeding a script to an interpreter through stdin evades inspection; not allowed for any agent. Run the command directly instead.")
    hb_noexe = head_base[:-4] if head_base.endswith(".exe") else head_base
    if hb_noexe == "eval":
        deny("eval", "eval evades inspection; not allowed for any agent.")
    if hb_noexe in ("install", "rsync") and not _is_plain_rel_script(head_raw):
        deny("file-placement", "install/rsync place files outside the path checks; use the file tools.")
    if hb_noexe == "dd" and any(a.startswith("of=") for _, a in args):
        deny("dd-write", "'dd of=' writes files outside the path checks; it is not allowed.")
    if hb_noexe == "patch" and not _is_plain_rel_script(head_raw):
        deny("patch-apply", "'git apply' and 'patch' bypass the path-checked file tools; make the edits directly.")
    if hb_noexe in ("node", "nodejs", "deno", "bun", "ts-node", "perl", "ruby", "php"):
        q_ep = [m.group(1) for m in re.finditer(r"(?:^|[\s;&|(){}=])(-[A-Za-z]*[ep])['\"]", raw_cmd)]
        for _, a in args:
            if (re.match(r"^(?:-[A-Za-z]*[ep](?![A-Za-z])|--eval(?:=|$)|--print(?:=|$))", a)
                    or (a.startswith("-") and any(a.startswith(p) for p in q_ep))):
                deny("inline-interpreter", "inline interpreter code (-e/--eval/-p) is not allowed for any agent; file changes go through the file tools.")
    if hb_noexe == "chmod":
        rem_args: list[str] = []
        has_dash_mode = False
        has_ref = False
        seen_dd = False
        ci = 0
        while ci < len(args):
            _, tok = args[ci]
            if not seen_dd:
                if tok == "--":
                    seen_dd = True
                    ci += 1
                    continue
                if tok.startswith("--reference="):
                    has_ref = True
                    ci += 1
                    continue
                if tok == "--reference":
                    has_ref = True
                    ci += 2
                    continue
                if tok.startswith("-"):
                    if _CHMOD_DASH_MODE.match(tok):
                        has_dash_mode = True
                    ci += 1
                    continue
            rem_args.append(tok)
            ci += 1
        if not has_dash_mode and not has_ref and len(rem_args) >= 2 and _CHMOD_MODE.match(rem_args[0]):
            chmod_targets = rem_args[1:]
        else:
            chmod_targets = rem_args
        if not chmod_targets:
            deny("unresolved-target", f"'{head_raw}' target could not be resolved with confidence; {USE_TOOLS}.")
        for t in chmod_targets:
            if is_unresolved(t):
                deny("unresolved-target", f"'{head_raw}' target '{t}' cannot be resolved with confidence; {USE_TOOLS}.")
            scope(head_raw, t)
        return
    if head_base in ("find", "find.exe"):
        for ai, (_, a) in enumerate(args):
            al = a.lower()
            if al == "-delete":
                deny("find-mutation", "'find -delete' is not allowed for any agent; delete files with the file tools inside the scope.")
            if al in ("-exec", "-execdir", "-ok", "-okdir"):
                nxt = args[ai + 1][1].lower() if ai + 1 < len(args) else ""
                if _base(nxt) not in READ_ONLY:
                    deny("find-mutation", f"'find {a} {nxt}' can mutate files outside inspection; only read-only commands may follow -exec.")
    if head_base in ("xargs", "xargs.exe"):
        xi = 0
        while xi < len(args):
            a = args[xi][1]
            if a in ("-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a", "--delimiter", "--max-args", "--max-procs"):
                xi += 2
                continue
            if a.startswith("-"):
                xi += 1
                continue
            break
        nxt = args[xi][1].lower() if xi < len(args) else "echo"
        if _base(nxt) not in READ_ONLY:
            deny("xargs-mutation", f"'xargs {nxt}' runs commands on unchecked arguments; only read-only commands are allowed after xargs.")
    if head in ("set-alias", "sal", "new-alias", "nal", "import-alias", "ipal"):
        deny("ps-alias", "defining PowerShell aliases is not allowed for any agent (an alias hides the real command from this guard).")
    if head in ("invoke-item", "ii"):
        deny("launcher", "Invoke-Item/ii opens or runs files with their default program outside inspection; not allowed for any agent.")
    if head == "add-type":
        deny("add-type", "Add-Type compiles and loads code that this guard cannot inspect; not allowed for any agent.")
    if (hb_noexe in LAUNCHERS and hb_noexe != "sc") or head_base == "sc.exe":
        deny("launcher", f"'{head_raw}' launches other programs outside this guard's inspection; not allowed for any agent.")
    if head == "start-threadjob":
        deny("background-job", "PowerShell Start-ThreadJob background execution is not allowed for any agent.")
    if head_base in ("cmd", "cmd.exe"):
        for _, a in args:
            if a.lower() in ("/c", "/k", "//c", "//k", "-c", "-k"):
                deny("nested-shell", f"nested 'cmd /c' evades path and scope inspection; run commands directly or {USE_TOOLS}.")
    if head in ("invoke-expression", "iex"):
        deny("eval", f"PowerShell Invoke-Expression/iex (eval) is not allowed for any agent; run commands directly or {USE_TOOLS}.")
    if head in ("invoke-command", "icm"):
        deny("ps-dynamic-invoke", "PowerShell Invoke-Command/icm dynamic invocation is not allowed for any agent.")
    if head in ("start-job", "sajb"):
        deny("background-job", "PowerShell Start-Job/sajb background scriptblock execution is not allowed for any agent.")
    if head in ("start-process", "saps"):
        deny("launcher", "PowerShell Start-Process/saps spawns detached processes that evade inspection; run commands directly.")
    if hb_noexe in ("ln", "mklink"):
        deny("link-create", f"link creation ('{head_raw}') is not allowed for any agent.")

    if head in ("expand-archive", "compress-archive"):
        dests, pos = [], []
        ai = 0
        while ai < len(args):
            _, tok = args[ai]
            tl = tok.lower()
            if tl == "-destinationpath":
                if ai + 1 < len(args):
                    dests.append(args[ai + 1][1])
                    ai += 2
                else:
                    deny("missing-target", f"'{head_raw}' -DestinationPath has no value.")
                continue
            if tl.startswith("-destinationpath:") or tl.startswith("-destinationpath="):
                dests.append(tok.split(":" if ":" in tok else "=", 1)[1])
                ai += 1
                continue
            if tl in ("-path", "-literalpath", "-compressionlevel"):
                ai += 2
                continue
            if tl.startswith("-"):
                ai += 1
                continue
            pos.append(tok)
            ai += 1
        if not dests:
            if len(pos) >= 2:
                dests = [pos[1]]
            elif head == "expand-archive":
                dests = ["."]
            else:
                deny("unresolved-target", f"'{head_raw}' destination could not be resolved with confidence.")
        for d in dests:
            if is_unresolved(d):
                deny("unresolved-target", f"'{head_raw}' destination '{d}' cannot be resolved with confidence.")
            scope(head_raw, d)
        return

    if head_base in ("tar", "tar.exe"):
        is_extract = False
        dest_dir = None
        ti = 0
        while ti < len(args):
            _, tok = args[ti]
            if tok in ("--extract", "--get"):
                is_extract = True
            elif tok.startswith("-") and not tok.startswith("--"):
                if "x" in tok[1:]:
                    is_extract = True
            elif ti == 0 and not tok.startswith("-") and "x" in tok and all(ch in "xctrvfzpjkJmoO" for ch in tok):
                is_extract = True
            if tok in ("-C", "--directory"):
                if ti + 1 < len(args):
                    dest_dir = args[ti + 1][1]
                    ti += 2
                    continue
                deny("missing-target", "'tar -C' has no destination directory.")
            elif tok.startswith("--directory="):
                dest_dir = tok.split("=", 1)[1]
            elif tok.startswith("-C") and len(tok) > 2:
                dest_dir = tok[2:]
            ti += 1
        if is_extract:
            target_dir = dest_dir if dest_dir is not None else "."
            if is_unresolved(target_dir):
                deny("unresolved-target", f"'tar -x' destination '{target_dir}' cannot be resolved with confidence.")
            scope("tar -x", target_dir)
        return

    if head_base in ("unzip", "unzip.exe"):
        read_only = False
        dest_dir = None
        ui = 0
        while ui < len(args):
            _, tok = args[ui]
            if tok in ("-l", "-t", "-Z", "-p", "-c", "-v", "-h", "--help"):
                read_only = True
            elif tok == "-d":
                if ui + 1 < len(args):
                    dest_dir = args[ui + 1][1]
                    ui += 2
                    continue
                deny("missing-target", "'unzip -d' has no destination directory.")
            elif tok.startswith("-d") and len(tok) > 2:
                dest_dir = tok[2:]
            ui += 1
        if not read_only:
            target_dir = dest_dir if dest_dir is not None else "."
            if is_unresolved(target_dir):
                deny("unresolved-target", f"'unzip' destination '{target_dir}' cannot be resolved with confidence.")
            scope("unzip", target_dir)
        return

    if head_base in WEB_FETCHERS:
        out_targets = []
        wi = 0
        is_curl = head_base in ("curl", "curl.exe")
        while wi < len(args):
            _, tok = args[wi]
            tl = tok.lower()
            if tl in ("-outfile", "--output", "--output-document") or tok == "-o" or (not is_curl and tok == "-O"):
                if wi + 1 < len(args):
                    out_targets.append(args[wi + 1][1])
                    wi += 2
                else:
                    deny("missing-target", f"'{head_raw}' flag '{tok}' has no target path.")
                continue
            if is_curl and (tok == "-O" or tl in ("--remote-name", "--remote-name-all")):
                deny("remote-name-download", f"'{head_raw} {tok}' writes a remote-named file to the working directory; pass an explicit -o target inside the scope or /tmp.")
            if tl.startswith("-outfile:") or tl.startswith("-outfile="):
                out_targets.append(tok.split(":" if ":" in tok else "=", 1)[1])
            elif tl.startswith("--output=") or tl.startswith("--output-document="):
                out_targets.append(tok.split("=", 1)[1])
            elif len(tok) > 2 and (tok.startswith("-o") or (not is_curl and tok.startswith("-O"))):
                out_targets.append(tok[2:])
            wi += 1
        for t in out_targets:
            if is_unresolved(t):
                deny("unresolved-target", f"'{head_raw}' output target '{t}' cannot be resolved with confidence.")
            scope(head_raw, t)
        return

    if hb_noexe not in CONTENT_WRITERS and hb_noexe not in SCOPE_MUTATORS and hb_noexe not in PS_ALIAS_MUTATORS:
        return

    named: dict[str, list[str]] = {}
    positional = []
    item_type = ""
    i = 0
    while i < len(args):
        _, tok = args[i]
        tlow = tok.lower()
        if tlow.startswith("-"):
            if ":" in tlow or "=" in tlow:
                sep = ":" if ":" in tlow else "="
                k, v = tok.split(sep, 1)
                kl = k.lower()
                if kl in ("-itemtype", "-type"):
                    item_type = v.lower()
                elif kl in PATH_FLAGS:
                    named.setdefault(kl, []).append(v)
                i += 1
                continue
            if tlow in ("-itemtype", "-type"):
                if i + 1 < len(args):
                    item_type = args[i + 1][1].lower()
                    i += 2
                else:
                    i += 1
                continue
            if tlow in PATH_FLAGS:
                if i + 1 < len(args):
                    named.setdefault(tlow, []).append(args[i + 1][1])
                    i += 2
                else:
                    deny("missing-target", f"PowerShell '{head_raw}' flag '{tok}' has no target path.")
                continue
            if tlow in VALUE_FLAGS:
                i += 2
                continue
            i += 1
            continue
        positional.append(tok)
        i += 1

    if hb_noexe in ("new-item", "ni") and item_type in LINK_TYPES:
        deny("link-create", f"link creation ('{head_raw} -ItemType {item_type}') is not allowed for any agent.")

    def unresolved(t, what="target"):
        deny("unresolved-target", f"'{head_raw}' {what} '{t}' cannot be resolved with confidence; {USE_TOOLS}.")

    if hb_noexe in CONTENT_WRITERS:
        raw_t = named.get("-path", []) + named.get("-literalpath", []) + named.get("-filepath", [])
        if not raw_t and positional:
            raw_t = [positional[0]]
        targets = _expand_paths(raw_t)
        if not targets:
            deny("unresolved-target", f"'{head_raw}' write target could not be resolved with confidence; {USE_TOOLS}.")
        for t in targets:
            if is_unresolved(t):
                unresolved(t)
            tmp_only(head_raw, t)
    elif hb_noexe in ("new-item", "ni", "set-item", "si", "set-itemproperty", "sp"):
        paths = _expand_paths(named.get("-path", []) + named.get("-literalpath", []))
        names = _expand_paths(named.get("-name", []))
        if not paths and positional:
            paths = _expand_paths([positional[0]])
        targets = []
        if paths and names and hb_noexe in ("new-item", "ni"):
            for p in paths:
                for nm in names:
                    if is_unresolved(p) or is_unresolved(nm):
                        deny("unresolved-target", f"PowerShell '{head_raw}' target cannot be resolved with confidence.")
                    targets.append(p.rstrip("/\\") + "/" + nm.lstrip("/\\"))
        else:
            targets = paths or names
        if not targets:
            deny("unresolved-target", f"PowerShell '{head_raw}' target could not be resolved with confidence.")
        for t in targets:
            if is_unresolved(t):
                unresolved(t)
            scope(head_raw, t)
    elif hb_noexe in ("copy-item", "copy", "cpi", "cp"):
        dests = _expand_paths(named.get("-destination", []))
        if not dests:
            if len(positional) >= 2:
                dests = _expand_paths([positional[-1]])
            elif (named.get("-path") or named.get("-literalpath")) and positional:
                dests = _expand_paths([positional[-1]])
        if not dests:
            deny("unresolved-target", f"PowerShell '{head_raw}' destination could not be resolved with confidence.")
        for t in dests:
            if is_unresolved(t):
                unresolved(t, "destination")
            scope(head_raw, t)
    elif hb_noexe in ("rename-item", "ren", "rni"):
        srcs = _expand_paths(named.get("-path", []) + named.get("-literalpath", []))
        new_names = _expand_paths(named.get("-newname", []))
        if not srcs and positional:
            srcs = _expand_paths([positional[0]])
        if not new_names and len(positional) >= 2:
            new_names = _expand_paths([positional[1]])
        if not srcs or not new_names:
            deny("unresolved-target", f"PowerShell '{head_raw}' source/new name could not be resolved with confidence.")
        for s_item in srcs:
            if is_unresolved(s_item):
                unresolved(s_item)
            scope(head_raw, s_item)
            parent = os.path.dirname(s_item.replace("\\", "/"))
            for nm in new_names:
                if is_unresolved(nm):
                    unresolved(nm, "new name")
                dest = (parent + "/" + nm) if parent and "/" not in nm and "\\" not in nm else nm
                scope(head_raw, dest)
    else:
        raw_t = (named.get("-path", []) + named.get("-literalpath", [])
                 + named.get("-destination", []) + positional)
        targets = _expand_paths(raw_t)
        if not targets:
            deny("unresolved-target", f"'{head_raw}' target could not be resolved with confidence.")
        for t in targets:
            if is_unresolved(t):
                unresolved(t)
            scope(head_raw, t)
