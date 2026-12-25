"""Real-instance protection shared by the test suites (TASK 003-E).

The panel keeps the operator's live data in ``instance/``: the SQLite
database, the master key, the CA key and the first-run credentials. A test
must never read or write those files. This module is the one place that
decides whether a path a test is about to use is provably disposable.

The policy is fail-closed:

  * a writable test path must canonicalise (symlinks AND Windows junctions
    resolved) to a location under the system temp directory;
  * it must not resolve into the repository's ``instance/`` directory;
  * it must not resolve into the repository at all (test data does not
    belong in the source tree);
  * a path that cannot be canonicalised - or one containing a NUL byte - is
    rejected, never assumed safe.

``check_disposable_repo`` is the harness-level variant: run_all_tests.py
resets the instance database, so it may run only when the WHOLE checkout is
a copy under the temp directory and instance/ still resolves inside it.

Reading fixed fixture files or taking read-only evidence snapshots of the
real instance is a different act from writing it, and is not what this guard
polices. Use it for every path a test will WRITE (a database file, a
workspace copy, a panel instance directory).

    from test_isolation import temporary_workspace, check_writable_path
    ws = temporary_workspace("zefira_suite_")
    panel_instance = os.path.join(ws, "instance")
    check_writable_path(panel_instance, "panel instance")
"""
import os
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
REAL_INSTANCE = REPO_ROOT / "instance"

# Files whose loss or alteration would harm a live panel. Exposed so tests
# can hash them for integrity evidence without re-inventing the list.
SENSITIVE_NAMES = (
    "zefira.db", "zefira.db-wal", "zefira.db-shm",
    "secret.key", "ca.key", "ca.crt", "first-run-credentials.txt",
)


class RealInstanceAccessError(RuntimeError):
    """A test tried to use a writable path that is (or may be) real data."""


def _canonical(path) -> str:
    """Absolute, junction/symlink-resolved form of ``path``.

    The deepest EXISTING ancestor is resolved with ``os.path.realpath``
    (which follows junctions as well as symlinks on Windows); a tail that
    does not exist yet is appended verbatim. Resolution failure propagates:
    the caller turns it into a rejection, never a pass.
    """
    raw = os.fspath(path)
    if not raw or "\x00" in raw:
        raise ValueError("path is empty or contains a NUL byte")
    p = os.path.abspath(raw)
    tail = []
    while True:
        if os.path.exists(p):
            return os.path.join(os.path.realpath(p), *reversed(tail))
        parent = os.path.dirname(p)
        if parent == p:
            raise OSError("no existing ancestor for %r" % (path,))
        tail.append(os.path.basename(p))
        p = parent


def _within(child: str, parent: str) -> bool:
    child = os.path.normcase(child)
    parent = os.path.normcase(parent)
    return child == parent or child.startswith(parent + os.sep)


def repo_is_disposable_copy() -> bool:
    """True when this repository itself lives under the temp directory.

    That is how run_all_tests.py is meant to be used: on a throwaway copy.
    Inside such a copy the panel's instance/ is test data too; outside one it
    is the operator's live data. Anything resolving out of the temp tree is
    still refused by check_writable_path.
    """
    try:
        return _within(_canonical(REPO_ROOT), _canonical(tempfile.gettempdir()))
    except (OSError, ValueError):
        return False


def sensitive_paths() -> tuple[str, ...]:
    """Absolute paths of the files in the real instance/ worth hashing."""
    return tuple(str(REAL_INSTANCE / n) for n in SENSITIVE_NAMES)


def check_writable_path(path, what: str = "test path") -> str:
    """Return the canonical path, or raise RealInstanceAccessError.

    This is the single decision every suite should route a writable test
    path through. Anything it cannot positively prove disposable is refused.
    """
    try:
        canon = _canonical(path)
        real = _canonical(REAL_INSTANCE)
        repo = _canonical(REPO_ROOT)
        tmp = _canonical(tempfile.gettempdir())
    except (OSError, ValueError) as exc:
        raise RealInstanceAccessError(
            "%s %r cannot be canonicalised (%s); refusing to run"
            % (what, path, exc)) from exc
    if _within(canon, real):
        raise RealInstanceAccessError(
            "%s %r resolves to the REAL panel instance (%s). Tests must "
            "never write the operator's live data; use a temporary copy."
            % (what, path, real))
    if _within(canon, repo):
        raise RealInstanceAccessError(
            "%s %r is inside the repository (%s); test data belongs in a "
            "temporary workspace, not in the source tree."
            % (what, path, repo))
    if not _within(canon, tmp):
        raise RealInstanceAccessError(
            "%s %r is not under the system temp directory (%s); cannot "
            "prove it is disposable, so refusing to run."
            % (what, path, tmp))
    return canon


def check_disposable_repo() -> str:
    """Allow a test harness to use this whole checkout only if it is a copy.

    run_all_tests.py resets the instance database between suites, so it may
    only run where the entire repository lives under the temp directory
    (a throwaway copy) AND the instance directory still resolves inside that
    temp tree. A junction from the copy back to real data fails the second
    condition, which is the one a naive cwd check would miss.
    """
    try:
        repo = _canonical(REPO_ROOT)
        inst = _canonical(REAL_INSTANCE)
        tmp = _canonical(tempfile.gettempdir())
    except (OSError, ValueError) as exc:
        raise RealInstanceAccessError(
            "the repository cannot be canonicalised (%s); refusing to run"
            % (exc,)) from exc
    if not _within(repo, tmp):
        raise RealInstanceAccessError(
            "this repository (%s) is not a disposable copy under the temp "
            "directory (%s). The harness RESETS instance/ between suites, so "
            "running it here would destroy live data." % (repo, tmp))
    if not _within(inst, tmp):
        raise RealInstanceAccessError(
            "instance/ (%s) resolves OUTSIDE the temp tree (%s): it is a "
            "junction back to real data, so the harness refuses to reset it."
            % (inst, tmp))
    return repo


def temporary_workspace(prefix: str = "zefira_test_") -> str:
    """A fresh temp directory, validated by check_writable_path.

    The temp ROOT is validated BEFORE mkdtemp: if TMP/TEMP itself resolves to
    real data (e.g. someone exported TMP=instance/), nothing may be created
    there even briefly.
    """
    root = tempfile.gettempdir()
    check_writable_path(root, "system temp directory")
    path = tempfile.mkdtemp(prefix=prefix, dir=root)
    return check_writable_path(path, "temporary workspace")


def panel_workspace(prefix: str = "zefira_panel_", extra_files=()):
    """A temp copy of the panel application, ready for `uvicorn main:app`.

    Returns (workspace, instance_dir). The caller MUST start the panel with
    cwd=workspace and read its first-run credentials from instance_dir: that
    is what keeps the panel's database, API tokens, settings and audit rows
    out of the real instance/.
    """
    import shutil

    ws = temporary_workspace(prefix)
    files = ("main.py", "config.py", "database.py", "security.py", "rbac.py",
             "protocols.py", "schemas.py", "VERSION", "ai_knowledge.json") \
        + tuple(extra_files or ())
    for name in files:
        src = os.path.join(REPO_ROOT, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(ws, name))
    for name in ("templates", "static"):
        src = os.path.join(REPO_ROOT, name)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(ws, name), dirs_exist_ok=True)
    inst = os.path.join(ws, "instance")
    check_writable_path(inst, "panel instance")
    return ws, inst


def subprocess_env(**extra) -> dict:
    """Environment for a test subprocess, with external data sources removed.

    DATABASE_URL is dropped: inheriting an operator's value would point the
    child at a database outside the workspace no matter what cwd says. A
    caller that really wants it can pass it explicitly in `extra`.
    """
    env = dict(os.environ)
    env.pop("DATABASE_URL", None)
    env.update({k: str(v) for k, v in extra.items()})
    return env


def live_base(argv=None, env_var: str = "ZEFIRA_LIVE_TARGET",
              *, required: bool = True) -> str:
    """The panel URL a LIVE suite may mutate, or a refusal/empty string.

    Live suites write through the target's API, so they run only when the
    operator named the target explicitly - argv[1] or the env var. The old
    silent 127.0.0.1 default meant an accidental run could mutate whatever
    panel happened to listen there (in a checkout, the real instance).

    `required=False` is for suites that are OFFLINE by default and only run
    their live probes when a target was named: they get "" and must skip the
    live part. A target that IS given must always be a valid http(s) URL.
    """
    argv = sys.argv if argv is None else argv
    raw = ((argv[1] if len(argv) > 1 else "")
           or os.environ.get(env_var, "")).strip()
    if not raw:
        if not required:
            return ""
        raise SystemExit(
            "refusing to run: this suite is LIVE and no target panel was "
            "given.\n  Pass it explicitly: python %s http://127.0.0.1:8011 "
            "admin PASSWORD\n  or set %s. It WRITES to the target panel."
            % (os.path.basename(argv[0] or "suite.py"), env_var))
    if not re.match(r"^https?://[^\s/]+", raw):
        raise SystemExit(
            "refusing to run: %r is not an http(s) panel URL" % (raw,))
    return raw.rstrip("/")


def check_test_database(path, what: str = "test database") -> str:
    """A database a test may WRITE, or a refusal.

    A path under the real instance/ is allowed only when the whole checkout
    is a disposable copy under the temp directory (run_all_tests's model);
    anything else must pass check_writable_path.
    """
    canon = _canonical(path)
    real = _canonical(REAL_INSTANCE)
    if _within(canon, real):
        check_disposable_repo()
        return canon
    return check_writable_path(path, what)


def instance_snapshot() -> dict:
    """{filename: sha256} for the sensitive files in the real instance/.

    Read-only: it hashes file BYTES and never opens the database, so taking
    evidence cannot itself create WAL/SHM files or lock anything. An absent
    file is recorded as None so "it disappeared" is visible, not silent.
    """
    import hashlib

    out = {}
    for name in SENSITIVE_NAMES:
        path = REAL_INSTANCE / name
        try:
            if not path.is_file():
                out[name] = None
                continue
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            out[name] = h.hexdigest()
        except OSError as exc:
            out[name] = "unreadable: %s" % exc
    return out
