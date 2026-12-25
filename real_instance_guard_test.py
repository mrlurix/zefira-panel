"""TASK 003-E: the real instance is protected from every test.

Two things are proven here.

1. The reusable guard (test_isolation.py) refuses every way of reaching the
   repository's real instance/ - direct, relative, canonical-equivalent, via
   a Windows junction - accepts genuinely temporary paths, and fails closed
   on anything it cannot prove disposable.

2. mcp_conformance_test.py no longer drives the real instance: its panel and
   its stdio server run from a guarded temp workspace, and when the
   environment itself resolves to the real instance the suite exits 2
   (nothing proven) after creating NOTHING there. The guard takes its
   snapshot of the real instance independently, and asserts it is unchanged.

Run:  python real_instance_guard_test.py
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import test_isolation as iso  # noqa: E402

ok = []


def check(name, cond, detail=""):
    ok.append((name, bool(cond)))
    print("[%s] %s%s" % ("PASS" if cond else "FAIL", name,
                         ("  -> " + str(detail)[:190])
                         if (detail and not cond) else ""))


def refused(path, what="test path"):
    try:
        iso.check_writable_path(path, what)
        return False
    except iso.RealInstanceAccessError:
        return True


TMP = tempfile.gettempdir()
REAL_DB = os.path.join(str(iso.REAL_INSTANCE), "zefira.db")

# ------------------------------------------------------- 1. Real Path Protection
check("1. the real database path is refused", refused(REAL_DB))
check("1b. the real instance directory itself is refused",
      refused(str(iso.REAL_INSTANCE)))
_old = os.getcwd()
try:
    os.chdir(ROOT)
    check("2. a relative path to the real database is refused",
          refused("instance/zefira.db"))
finally:
    os.chdir(_old)
check("3. a canonical-equivalent path is refused",
      refused(os.path.join(str(iso.REAL_INSTANCE), "..", "instance",
                           "zefira.db")))

# Windows junction: no admin needed, and realpath resolves it.
link = os.path.join(TMP, "zef_003e_junction_%d" % os.getpid())
subprocess.run(["cmd", "/c", "mklink", "/J", link, str(iso.REAL_INSTANCE)],
               capture_output=True)
try:
    made = os.path.exists(os.path.join(link, "zefira.db"))
    check("4. a junction to the real instance is refused (Windows)",
          made and refused(os.path.join(link, "zefira.db")),
          "junction created: %s" % made)
finally:
    if os.path.exists(link):
        os.rmdir(link)  # removes the junction, never its target

# A directory symlink is the other Windows form; it needs a privilege.
slink = os.path.join(TMP, "zef_003e_symlink_%d" % os.getpid())
try:
    os.symlink(str(iso.REAL_INSTANCE), slink, target_is_directory=True)
    linked = os.path.exists(os.path.join(slink, "zefira.db"))
except (OSError, NotImplementedError):
    linked = False
if linked:
    check("4b. a directory symlink to the real instance is refused",
          refused(os.path.join(slink, "zefira.db")))
    try:
        os.unlink(slink)
    except OSError:
        pass
else:
    print("[--] 4b. symlink creation is not permitted here; "
          "the junction check above covers Windows")

tmp_db = os.path.join(TMP, "zef_003e_guard_%d.db" % os.getpid())
check("5. a temporary database path is accepted",
      iso.check_writable_path(tmp_db) == os.path.join(
          os.path.realpath(TMP), os.path.basename(tmp_db)))
ws = iso.temporary_workspace("zefira_guard_")
check("6. a temporary workspace is accepted",
      os.path.isdir(ws) and iso.check_writable_path(ws))
check("7. a path with a NUL byte is refused", refused("bad\x00path"))
check("7b. a non-temporary path is refused (fail-closed)",
      refused(os.path.join(os.path.dirname(TMP), "zef_003e_not_temp.db")))
check("7c. a repo-internal path is refused",
      refused(os.path.join(ROOT, "zef_003e_should_not_exist.db")))
try:
    iso.check_disposable_repo()
    harness_ok = True
except iso.RealInstanceAccessError:
    harness_ok = False
check("7e. check_disposable_repo accepts a temp copy and refuses a real checkout",
      harness_ok == iso.repo_is_disposable_copy(),
      "repo_is_disposable_copy=%s harness_ok=%s"
      % (iso.repo_is_disposable_copy(), harness_ok))

# ------------------------------------------------- 1b. live/test DB helpers
def raises(fn, *a, **k):
    try:
        fn(*a, **k)
        return False
    except (iso.RealInstanceAccessError, SystemExit):
        return True


check("7f. a writable test DB inside the checkout's instance is allowed "
      "only on a disposable copy",
      raises(iso.check_test_database, REAL_DB) == (not iso.repo_is_disposable_copy()),
      "repo_is_disposable_copy=%s" % iso.repo_is_disposable_copy())
check("7g. a canonical-equivalent real DB path gets the same answer",
      raises(iso.check_test_database,
             os.path.join(str(iso.REAL_INSTANCE), "..", "instance", "zefira.db"))
      == (not iso.repo_is_disposable_copy()))
check("7h. an arbitrary temp DB is accepted by the write guard",
      iso.check_test_database(tmp_db) == os.path.join(
          os.path.realpath(TMP), os.path.basename(tmp_db)))
check("7i. a LIVE target is refused when none was given",
      raises(iso.live_base, ["suite.py"]))
check("7j. an invalid LIVE target is refused",
      raises(iso.live_base, ["suite.py", "not-a-url"]))
check("7k. an explicit LIVE target is accepted",
      iso.live_base(["suite.py", "http://127.0.0.1:8011/"])
      == "http://127.0.0.1:8011")
_old_env = os.environ.get("ZEFIRA_LIVE_TARGET")
os.environ["ZEFIRA_LIVE_TARGET"] = "https://panel.example:8443"
try:
    env_ok = iso.live_base(["suite.py"]) == "https://panel.example:8443"
finally:
    if _old_env is None:
        os.environ.pop("ZEFIRA_LIVE_TARGET", None)
    else:
        os.environ["ZEFIRA_LIVE_TARGET"] = _old_env
check("7l. the LIVE target may also come from ZEFIRA_LIVE_TARGET", env_ok)
_old_dburl = os.environ.get("DATABASE_URL")
os.environ["DATABASE_URL"] = "sqlite:///" + REAL_DB
try:
    env_clean = iso.subprocess_env(ZEFIRA_X="1")
finally:
    if _old_dburl is None:
        os.environ.pop("DATABASE_URL", None)
    else:
        os.environ["DATABASE_URL"] = _old_dburl
check("7m. subprocess_env never leaks DATABASE_URL into a child",
      "DATABASE_URL" not in env_clean and env_clean.get("ZEFIRA_X") == "1",
      env_clean.get("DATABASE_URL"))
check("7n. subprocess_env keeps an explicitly passed DATABASE_URL",
      iso.subprocess_env(DATABASE_URL="sqlite:///x").get("DATABASE_URL")
      == "sqlite:///x")
check("7d. an unresolvable drive path is refused", refused("Q:\\nope\\z.db"))

# ------------------------------------------------- 2. MCP conformance isolation
with open(os.path.join(ROOT, "mcp_conformance_test.py"), encoding="utf-8") as fh:
    src = fh.read()
# Comments explain the old defect and quote the old paths; only CODE counts.
code = "\n".join(ln for ln in src.splitlines()
                 if not ln.strip().startswith("#"))
check("8. the MCP suite builds its panel in a guarded temp workspace",
      "test_isolation.temporary_workspace(" in code
      and "check_writable_path(INSTANCE" in code)
check("8b. its panel process runs with cwd=WS, never the repository",
      "cwd=WS" in code and "cwd=ROOT" not in code)
check("9-11. credentials, database and stdio server all come from the "
      "workspace, never ROOT/instance",
      'os.path.join(INSTANCE, "first-run-credentials.txt")' in code
      and 'os.path.join(WS, "mcp_server.py")' in code
      and 'os.path.join(ROOT, "instance", "first-run-credentials.txt")'
      not in code)
check("12. the temporary workspace is removed after the run",
      "shutil.rmtree(WS" in src)

# The real behaviour: an environment whose temp directory IS the real
# instance must stop the suite with exit 2 before anything is created.
before = iso.instance_snapshot()
env = dict(os.environ, TMP=str(iso.REAL_INSTANCE),
           TEMP=str(iso.REAL_INSTANCE))
r = subprocess.run(
    [sys.executable, os.path.join(ROOT, "mcp_conformance_test.py")],
    cwd=ROOT, env=env, capture_output=True, text=True, timeout=180,
    encoding="utf-8", errors="replace")
out = (r.stdout or "") + (r.stderr or "")
after = iso.instance_snapshot()
check("13. an environment that resolves to the real instance exits 2 "
      "(never a fake pass)", r.returncode == 2, r.returncode)
check("13b. and the message names the real instance",
      "REAL panel instance" in out, out[-220:])
check("14/15. the real instance's sensitive files are unchanged by that run",
      before == after,
      {k: (before[k], after[k]) for k in before if before[k] != after[k]})

# --------------------------------------------- 3. the known offenders, per file
def code_of(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        return "\n".join(ln for ln in fh.read().splitlines()
                         if not ln.strip().startswith("#"))


PANEL_SUITES = ("mcp_exec_test.py", "mcp_asgi_exec_test.py",
                "mcp_routes_test.py", "logging_format_test.py",
                "api_response_shapes_test.py", "telegram_center_test.py")
for name in PANEL_SUITES:
    c = code_of(name)
    check("%s: panel runs in a guarded temp workspace" % name,
          "test_isolation.panel_workspace(" in c
          and "cwd=WS" in c and "cwd=ROOT" not in c,
          "workspace=%s cwdWS=%s cwdROOT=%s"
          % ("test_isolation.panel_workspace(" in c, "cwd=WS" in c,
             "cwd=ROOT" in c))
    check("%s: panel credentials never come from the real instance" % name,
          'os.path.join(ROOT, "instance", "first-run-credentials.txt")' not in c)

atk = code_of("attack_test.py")
check("attack_test: its DB write is guarded by check_test_database",
      "check_test_database(" in atk and "sqlite3.connect(SAFE_DB_PATH)" in atk,
      "guard=%s safe-connect=%s"
      % ("check_test_database(" in atk, "sqlite3.connect(SAFE_DB_PATH)" in atk))
check("attack_test: its live target must be explicit",
      "test_isolation.live_base()" in atk)

# TASK 003-G: the two suites that used to open instance/zefira.db directly
# for writing. Both now decide their DB path through the central guard
# BEFORE the first login (live mode) or run their own panel from a guarded
# temp workspace (isolated mode); neither may keep the old literal connect.
for name in ("admin_rbac_test.py", "periodic_quota_test.py"):
    c = code_of(name)
    check("%s: direct DB access goes through the guard-validated path" % name,
          "check_test_database(" in c
          and "sqlite3.connect(TEST_DB_PATH)" in c
          and 'sqlite3.connect("instance/zefira.db")' not in c
          and "sqlite3.connect('instance/zefira.db')" not in c,
          "guard=%s safe-connect=%s literal=%s"
          % ("check_test_database(" in c,
             "sqlite3.connect(TEST_DB_PATH)" in c,
             'sqlite3.connect("instance/zefira.db")' in c))
    check("%s: isolated mode runs its own panel in a guarded workspace" % name,
          "test_isolation.panel_workspace(" in c and "cwd=WS" in c
          and "test_isolation.subprocess_env(" in c,
          "workspace=%s cwdWS=%s env=%s"
          % ("test_isolation.panel_workspace(" in c, "cwd=WS" in c,
             "test_isolation.subprocess_env(" in c))

LIVE_TARGET_SUITES = (
    "feature_test.py", "security_test.py", "functional_test.py",
    "attack_test.py", "attack_quota_test.py", "attack_paths_test.py",
    "admin_rbac_test.py", "user_groups_test.py", "bulk_ops_test.py",
    "periodic_quota_test.py", "frontend_bugs_test.py", "panel_sections_test.py",
    "settings_cards_test.py", "security_audit_test.py", "telegram_center_test.py",
)
not_guarded = [n for n in LIVE_TARGET_SUITES
               if "test_isolation.live_base()" not in code_of(n)]
check("every live-target suite requires an explicit target",
      not not_guarded, not_guarded)
check("run_all_tests refuses a checkout that is not a temp copy",
      "check_disposable_repo()" in code_of("run_all_tests.py"))

# ----------------------------------------------------------------- summary
passed = sum(1 for _, good in ok if good)
failed = len(ok) - passed
print("\n=== %d/%d checks passed ===" % (passed, len(ok)))
for name, good in ok:
    if not good:
        print("  FAILED: " + name)
sys.exit(1 if failed else 0)
