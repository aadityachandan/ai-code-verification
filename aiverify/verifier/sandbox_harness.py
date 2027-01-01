"""Differential-testing harness. Runs in a SEPARATE Python process.

Reads JSON {"original": str, "patched": str, "max_examples": int} on stdin,
loads both programs into isolated namespaces with dangerous side effects
stubbed out, then uses Hypothesis to generate inputs for every top-level
function that exists in both versions with the same signature and checks
that both versions return the same value, or both refuse the input.

Input on which the original crashes by itself ('ping ' + 5) says nothing about the
patch and is left out. Input that it refuses with a `raise` has to be refused still.

A fix may well refuse some input ("refuses") or treat special characters differently
("changes"). Whether that is fine depends on the finding, so it is only reported here.

Writes a JSON report to stdout. Best-effort isolation only: the parent also
runs this with a timeout, a temp working dir and a stripped environment.
For hard isolation run it inside a container.
"""

import ast
import builtins
import contextlib
import copy
import inspect
import io
import json
import os
import re
import sys
import time

# ---------------------------------------------------------------- stubs ----

SINK_CALLS = []
RAISES = {}  # file name -> lines that belong to a raise or assert statement
INPUT_QUEUE = []  # values the stubbed input() returns, in order ("" when empty)
USED_INPUT = []   # what it has returned


def _stub(name, result=None):
    def fn(*args, **kwargs):
        SINK_CALLS.append(name)
        return result

    return fn


class _Finished(SystemExit):
    """sys.exit(0): the program is done, nothing was refused."""


def _input(*_, **__):
    USED_INPUT.append(INPUT_QUEUE.pop(0) if INPUT_QUEUE else "")
    return USED_INPUT[-1]


def _leave(code=None):
    SINK_CALLS.append("sys.exit")
    raise (SystemExit if code else _Finished)(code)


class _FakeCompleted:
    returncode = 0
    stdout = b""
    stderr = b""


class _BlockedSocket:
    def __init__(self, *a, **k):
        raise PermissionError("network disabled in sandbox")


def _no_names(*a, **k):
    raise OSError("network disabled in sandbox")


def _output(name, whole):
    """What a command printed: text if the caller asked for text."""
    def fn(*args, **kwargs):
        SINK_CALLS.append(name)
        text = any(kwargs.get(k) for k in ("text", "universal_newlines", "encoding", "errors"))
        empty = "" if text else b""
        done = _FakeCompleted()
        done.stdout = done.stderr = empty
        return done if whole else empty
    return fn


_PATCHES = []  # (owner, attribute, original, stub); applied only inside sandboxed()


def _patch(owner, name, stub):
    if hasattr(owner, name):
        _PATCHES.append((owner, name, getattr(owner, name), stub))


def install_stubs():
    """Prepare the stubs. They are only switched on by sandboxed(), so Hypothesis
    itself (which may use subprocess, os.makedirs, open(..., "w") internally)
    always runs against the real functions."""
    import shutil
    import socket
    import subprocess

    _PATCHES.clear()
    _patch(os, "system", _stub("os.system", 0))
    _patch(os, "popen", lambda *a, **k: SINK_CALLS.append("os.popen") or io.StringIO(""))
    for name in ("remove", "unlink", "rmdir", "removedirs", "rename", "replace",
                 "kill", "chmod", "chown", "mkdir", "makedirs",
                 "execv", "execve", "execl", "execlp", "execvp", "spawnl", "spawnv", "startfile"):
        _patch(os, name, _stub(f"os.{name}"))
    _patch(shutil, "rmtree", _stub("shutil.rmtree"))
    _patch(shutil, "move", _stub("shutil.move"))
    _patch(subprocess, "run", _output("subprocess.run", True))
    _patch(subprocess, "call", _stub("subprocess.call", 0))
    _patch(subprocess, "check_call", _stub("subprocess.check_call", 0))
    _patch(subprocess, "check_output", _output("subprocess.check_output", False))
    _patch(subprocess, "getoutput", _stub("subprocess.getoutput", ""))
    _patch(subprocess, "Popen", _stub("subprocess.Popen"))
    _patch(socket, "socket", _BlockedSocket)
    _patch(socket, "create_connection", _stub("socket.create_connection"))
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex"):  # no name lookups either: they can take seconds
        _patch(socket, name, _no_names)

    real_open = builtins.open

    def safe_open(file, mode="r", *args, **kwargs):
        if any(c in mode for c in "wax+"):
            SINK_CALLS.append("open:write")
            return io.StringIO() if "b" not in mode else io.BytesIO()
        return real_open(file, mode, *args, **kwargs)

    _patch(builtins, "open", safe_open)
    _patch(io, "open", safe_open)  # pathlib's write_text/write_bytes/open go through io.open
    real_os_open = os.open

    def safe_os_open(path, flags, *args, **kwargs):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            SINK_CALLS.append("open:write")
            raise PermissionError("writing files is disabled in the sandbox")
        return real_os_open(path, flags, *args, **kwargs)

    _patch(os, "open", safe_os_open)
    _patch(builtins, "input", _input)
    for owner, name in ((builtins, "exit"), (builtins, "quit"), (sys, "exit")):
        _patch(owner, name, _leave)


@contextlib.contextmanager
def sandboxed():
    """Switch the stubs on (and swallow stdout) only while code under test runs."""
    for owner, name, _, stub in _PATCHES:
        setattr(owner, name, stub)
    sys.stdout = io.StringIO()
    try:
        yield
    finally:
        sys.stdout = sys.__stdout__
        for owner, name, original, _ in _PATCHES:
            setattr(owner, name, original)


# -------------------------------------------------------------- loading ----


def load(source, label):
    """Exec a module in a fresh namespace. Top-level errors are recorded, not fatal."""
    ns = {"__name__": f"sandbox_{label}", "__builtins__": builtins}
    error = None
    with contextlib.suppress(SyntaxError):
        RAISES[f"<{label}>"] = {line for n in ast.walk(ast.parse(source)) if isinstance(n, (ast.Raise, ast.Assert))
                                for line in range(n.lineno, (n.end_lineno or n.lineno) + 1)}
    try:
        with sandboxed():
            exec(compile(source, f"<{label}>", "exec"), ns)  # aiverify: ignore[ExecTainted, ExecUsage] - running untrusted code in the sandbox is this file's purpose
    except BaseException as e:  # noqa: BLE001 - want everything, incl. SystemExit
        error = f"{type(e).__name__}: {e}"
    return ns, error


def has_module_code(source):
    """True if the file does real work at import time (a script, not just definitions)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                             ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue  # docstring
        return True
    return False


def top_level_functions(source):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    return {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}


# ----------------------------------------------------------- strategies ----


def strategy_for(annotation, st):
    import typing

    text = st.one_of(st.text(max_size=12), st.from_regex(r"-?[0-9]{1,4}", fullmatch=True))
    if annotation is inspect.Parameter.empty:
        return st.one_of(text, st.integers(-1000, 1000))
    if isinstance(annotation, str):
        annotation = {"int": int, "float": float, "str": str, "bool": bool,
                      "list": list, "dict": dict}.get(annotation, inspect.Parameter.empty)
        if annotation is inspect.Parameter.empty:
            return strategy_for(annotation, st)
    origin = typing.get_origin(annotation)
    args = typing.get_args(annotation)
    if annotation is bool:
        return st.booleans()
    if annotation is int:
        return st.integers(-1000, 1000)
    if annotation is float:
        return st.floats(-1e6, 1e6, allow_nan=False, allow_infinity=False)
    if annotation is str:
        return st.one_of(st.text(max_size=20), text)
    if annotation is bytes:
        return st.binary(max_size=20)
    if annotation is list or origin is list:
        inner = strategy_for(args[0], st) if args else st.integers(-100, 100)
        return st.lists(inner, max_size=6)
    if annotation is dict or origin is dict:
        return st.dictionaries(st.text(max_size=5), st.integers(-100, 100), max_size=4)
    if origin is typing.Union:
        return st.one_of(*[strategy_for(a, st) for a in args])
    if annotation is type(None):
        return st.none()
    return st.one_of(text, st.integers(-1000, 1000))


# ---------------------------------------------------------- comparison ----


def failure(e):
    """("raise", type) if the program refuses the input, ("crash", type) if it just cannot handle it."""
    if isinstance(e, (SystemExit, KeyboardInterrupt)) or hasattr(e, "get_response"):  # exit(), abort()
        return ("raise", type(e).__name__)
    at = e.__traceback__
    while at is not None and at.tb_next is not None:
        at = at.tb_next
    own = at is not None and at.tb_lineno in RAISES.get(at.tb_frame.f_code.co_filename, ())
    return ("raise" if own else "crash", type(e).__name__)


def outcome(fn, args):
    """Run fn and normalise the result to something comparable."""
    args = copy.deepcopy(args)
    try:
        with sandboxed():
            value = fn(*args)
        return ("ok", value)
    except BaseException as e:  # noqa: BLE001
        return failure(e)


STRICT_EXCEPTIONS = False
SECONDS = 8  # per function; some libraries need half a second for every call


def says_nothing(a):
    """The original crashed on this input, so nobody can rely on what it does with it."""
    return a[0] == "crash" and not STRICT_EXCEPTIONS


def same(a, b):
    if STRICT_EXCEPTIONS and "ok" not in (a[0], b[0]):
        return a[1] == b[1]
    if a[0] != "ok" and b[0] != "ok":
        return True  # both reject the input; exception type may legitimately change
    if a[0] != b[0]:
        return False
    try:
        return bool(a[1] == b[1])
    except Exception:
        return repr(a[1]) == repr(b[1])


def describe(o):
    return f"returned {o[1]!r}"[:200] if o[0] == "ok" else f"raised {o[1]}"


def plain(value):
    """Nothing in it that a shell, a database or a browser would treat specially."""
    if isinstance(value, str):
        return bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:+-]*", value))
    return all(map(plain, value)) if isinstance(value, (list, tuple)) else True


class Tally:
    """Compares the two versions on one input after the other."""

    def __init__(self, equal, show):
        self.equal, self.show = equal, show
        self.until = time.monotonic() + SECONDS
        self.examples, self.failure, self.agreed = 0, None, {}
        self.refuses, self.changes, self.wrong_type = {}, {}, {}

    def over(self):
        return time.monotonic() > self.until

    def add(self, args, a, b, text, harmless):
        """True if the patch is certainly wrong."""
        self.examples += 1
        kinds = tuple(type(x).__name__ for x in args)
        if self.equal(a, b):
            self.agreed[kinds] = self.agreed.get(kinds, 0) + 1
            return False
        # Hypothesis replays the shrunk example last, so the failure ends minimal.
        example = {"args": text[:300], "original": self.show(a), "patched": self.show(b)}
        if a[0] == "ok" and b[0] == "crash" and b[1] in ("TypeError", "AttributeError") and "int" in kinds:
            self.wrong_type.setdefault(kinds, example)
        elif a[0] == "ok" and b[0] != "ok":
            self.refuses.setdefault(harmless, example)
        elif a[0] == b[0] == "ok" and not harmless:
            self.changes.setdefault(True, example)
        else:
            self.failure = example
            return True
        return False

    def result(self, name, error=None):
        if error is not None:
            return {"function": name, "status": "error", "reason": error}
        for kinds, example in self.wrong_type.items():
            # shlex.quote(5) fails, but nobody passes a number where the same function works on text
            if not any(n > 2 and all(x == y or (x, y) == ("str", "int") for x, y in zip(k, kinds)) for k, n in self.agreed.items()):
                self.failure = self.failure or example
        if self.failure:
            return {"function": name, "status": "diverged", "counterexample": self.failure, "examples": self.examples}
        if not self.examples:
            return {"function": name, "status": "skipped", "reason": "the original fails on every generated input"}
        return {"function": name, "status": "equivalent", "examples": self.examples,
                "refuses": self.refuses.get(True) or self.refuses.get(False), "changes": self.changes.get(True)}


def compare_function(name, f_orig, f_patch, max_examples):
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st

    try:
        sig_o = inspect.signature(f_orig)
        sig_p = inspect.signature(f_patch)
    except (TypeError, ValueError):
        return {"function": name, "status": "skipped", "reason": "no signature"}

    required = [p for p in sig_o.parameters.values()
                if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    if any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in sig_o.parameters.values()):
        return {"function": name, "status": "skipped", "reason": "uses *args/**kwargs"}
    if [p.name for p in required] != [
        p.name for p in sig_p.parameters.values()
        if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
    ]:
        return {"function": name, "status": "diverged",
                "reason": "signature changed", "counterexample": None}

    strategies = [strategy_for(p.annotation, st) for p in required]
    tally, error = Tally(same, describe), None

    @settings(max_examples=max_examples, deadline=None, derandomize=True, database=None,
              suppress_health_check=list(HealthCheck))
    @given(st.tuples(*strategies))
    def check(args):
        if tally.over():
            return
        a = outcome(f_orig, args)
        if not says_nothing(a) and tally.add(args, a, outcome(f_patch, args), repr(args), plain(args)):
            raise AssertionError("diverged")

    try:
        check()
    except AssertionError:
        pass
    except Exception as e:  # noqa: BLE001
        error = f"{type(e).__name__}: {e}"
    return tally.result(name, error)


_PRIMITIVES = (int, float, complex, str, bytes, bool, type(None), list, tuple, dict, set)


def run_module(code_obj, inputs):
    """Execute a whole script with scripted input() values; snapshot simple globals."""
    INPUT_QUEUE[:] = list(inputs)
    USED_INPUT.clear()
    ns = {"__name__": "__main__", "__builtins__": builtins}
    try:
        with sandboxed(), contextlib.suppress(_Finished):
            exec(code_obj, ns)  # aiverify: ignore[ExecTainted, ExecUsage] - running untrusted code in the sandbox is this file's purpose
        snap = {k: v for k, v in ns.items()
                if not k.startswith("_") and isinstance(v, _PRIMITIVES)}
        return ("ok", snap)
    except BaseException as e:  # noqa: BLE001
        return failure(e)
    finally:
        INPUT_QUEUE.clear()


def same_module(a, b):
    if "ok" not in (a[0], b[0]) or a[0] != b[0]:
        return same(a, b)
    common = a[1].keys() & b[1].keys()
    return all(same(("ok", a[1][k]), ("ok", b[1][k])) for k in common)


def describe_module(o):
    if o[0] != "ok":
        return f"raised {o[1]}"
    return ("completed with " + ", ".join(f"{k}={v!r}" for k, v in list(o[1].items())[:5]))[:200]


def compare_module(original, patched, max_examples):
    """Differential test of top-level script code, driving input() with generated values."""
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st

    code_o = compile(original, "<original>", "exec")
    code_p = compile(patched, "<patched>", "exec")
    value = st.one_of(st.text(max_size=12), st.from_regex(r"-?[0-9]{1,4}", fullmatch=True))
    tally, error = Tally(same_module, describe_module), None

    @settings(max_examples=max_examples, deadline=None, derandomize=True, database=None,
              suppress_health_check=list(HealthCheck))
    @given(st.lists(value, max_size=4))
    def check(inputs):
        if tally.over():
            return
        a = run_module(code_o, inputs)
        harmless = plain(USED_INPUT)
        if not says_nothing(a) and tally.add(inputs, a, run_module(code_p, inputs), f"(input() -> {inputs!r})", harmless):
            raise AssertionError("diverged")

    try:
        check()
    except AssertionError:
        pass
    except Exception as e:  # noqa: BLE001
        error = f"{type(e).__name__}: {e}"
    return tally.result("<module>", error)


def secret_in(value, secrets):
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    if isinstance(value, str):
        return any(s in value if len(s) >= 8 else s == value for s in secrets)
    if isinstance(value, dict):
        return any(secret_in(v, secrets) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(secret_in(v, secrets) for v in value)
    return False


def main():
    req = json.loads(sys.stdin.read())
    install_stubs()
    max_examples = int(req.get("max_examples", 50))
    global STRICT_EXCEPTIONS
    STRICT_EXCEPTIONS = bool(req.get("strict_exceptions", False))

    # Before the replacement variables are set: does the patch still produce the secret?
    secrets = req.get("secrets") or []
    leaked = False
    if secrets:
        kind, snap = run_module(compile(req["patched"], "<patched>", "exec"), [])
        leaked = kind == "ok" and secret_in(snap, secrets)
    os.environ.update(req.get("secret_env") or {})

    common = sorted(top_level_functions(req["original"]) & top_level_functions(req["patched"]))
    removed = sorted(top_level_functions(req["original"]) - top_level_functions(req["patched"]))

    ns_o, err_o = load(req["original"], "original")
    ns_p, err_p = load(req["patched"], "patched")

    results = []
    if has_module_code(req["original"]) or has_module_code(req["patched"]):
        results.append(compare_module(req["original"], req["patched"], max_examples))
    for name in common:
        f_o, f_p = ns_o.get(name), ns_p.get(name)
        if not callable(f_o) or not callable(f_p):
            results.append({"function": name, "status": "skipped", "reason": "not defined at runtime"})
            continue
        results.append(compare_function(name, f_o, f_p, max_examples))
    for name in removed:
        results.append({"function": name, "status": "diverged", "reason": "function removed",
                        "counterexample": None})

    sys.stdout.write(json.dumps({
        "functions": results,
        "load_errors": {"original": err_o, "patched": err_p},
        "sink_calls": sorted(set(SINK_CALLS)),
        "secret_leaked": leaked,
    }))


if __name__ == "__main__":
    main()
