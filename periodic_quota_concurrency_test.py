"""TASK 003-B: deterministic concurrency accounting for periodic quotas.

Runs the REAL implementation functions against a throwaway database in a
temporary copy of the application (never the repo's instance/). Threads are
synchronised with SQLAlchemy cursor events instead of sleeps: a thread is
paused right after it has READ a vpn_users row, the competing operation runs
to completion, and only then is the first thread allowed to WRITE. That makes
the interleaving exact and repeatable, and the final database values are
asserted exactly.

The operations driven are the production ones:
  - _api_patch_user_impl   (PATCH /api/users/{id}: add_used_gb / used_gb /
                            reset_used)
  - _api_reset_usage_impl   (POST /api/users/{id}/reset-usage)
  - _maybe_periodic_reset   (the rollover /sub and GET /api/users run)
with independent sessions and connections, exactly as concurrent requests
would.

Accounting semantics are the panel's established ones (periodic_quota_test
asserts them too): add_used_gb adds to used_gb AND to total_used_gb, and a
later reset/rollover moves the whole used_gb into total_used_gb once. The
invariants checked here are about CONCURRENCY: no increment may be lost or
applied twice by two racing operations.
"""
import os
import shutil
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ok = []


def check(name, cond, detail=""):
    ok.append((name, bool(cond)))
    print("[%s] %s%s" % ("PASS" if cond else "FAIL", name,
                         ("  -> " + str(detail)[:190])
                         if (detail and not cond) else ""))


# ---------------------------------------------------------------- the app copy
WORK = tempfile.mkdtemp(prefix="zefira_qconc_")
APP = os.path.join(WORK, "app")
os.makedirs(APP, exist_ok=True)
for name in ("main.py", "config.py", "database.py", "security.py",
             "rbac.py", "protocols.py", "schemas.py", "VERSION",
             "templates", "static"):
    src = os.path.join(ROOT, name)
    dst = os.path.join(APP, name)
    if os.path.isdir(src):
        shutil.copytree(src, dst, dirs_exist_ok=True)
    elif os.path.exists(src):
        shutil.copy2(src, dst)
sys.path.insert(0, APP)
os.environ.pop("DATABASE_URL", None)
os.environ.setdefault("ZEFIRA_ADMIN_USERNAME", "admin")
os.environ.setdefault("ZEFIRA_ADMIN_PASSWORD", "Concurrency2026!")

import main as panel  # noqa: E402
from database import Admin, VpnUser, utcnow  # noqa: E402
from schemas import UserPatchIn  # noqa: E402
from sqlalchemy import event  # noqa: E402
from starlette.requests import Request  # noqa: E402

db = panel.db
panel.db.init()

_uid = None
_admin_id = None
_reseller_id = None
_plain_token = None


def _request(method="PATCH", path="/api/users/1"):
    scope = {
        "type": "http", "method": method, "path": path,
        "raw_path": path.encode(), "query_string": b"", "headers": [],
        "client": ("127.0.0.1", 5555), "server": ("127.0.0.1", 8011),
        "scheme": "http", "http_version": "1.1",
    }
    return Request(scope)


def _setup():
    global _uid, _admin_id, _reseller_id, _plain_token
    with db.s() as s:
        owner = Admin(username="conc_owner", password_hash="x" * 20,
                      role="owner", is_active=True, token_version=0)
        reseller = Admin(username="conc_reseller", password_hash="x" * 20,
                         role="reseller", is_active=True, token_version=0)
        s.add_all([owner, reseller])
        s.flush()
        _admin_id, _reseller_id = owner.id, reseller.id
        _plain_token = uuid.uuid4().hex
        u = VpnUser(
            username="conc_user", protocol="vless", protocols="vless",
            note="", volume_gb=100, used_gb=5, token=_plain_token,
            secret_data="{}", is_active=True, total_used_gb=10,
            quota_period="daily",
            quota_reset_anchor=utcnow() - timedelta(days=2),
            quota_last_reset=utcnow() - timedelta(days=2),
            quota_period_volume_gb=100,
            expires_at=utcnow() + timedelta(days=30), created_at=utcnow())
        s.add(u)
        s.commit()
        _uid = u.id


_setup()


def _admin(role="owner"):
    with db.s() as s:
        row = s.get(Admin, _admin_id if role == "owner" else _reseller_id)
        return row


ADMIN = _admin("owner")
RESELLER = _admin("reseller")


def reset_user(used=5.0, total=10.0, anchor_days=2, period="daily",
               days=None, cap=100.0):
    with db.s() as s:
        u = s.get(VpnUser, _uid)
        anchor = utcnow() - timedelta(days=anchor_days)
        u.used_gb = used
        u.total_used_gb = total
        u.quota_period = period
        u.quota_period_days = days
        u.quota_reset_anchor = anchor
        u.quota_last_reset = anchor
        u.quota_period_volume_gb = cap
        s.commit()


def read_user():
    with db.s() as s:
        u = s.get(VpnUser, _uid)
        return {
            "used_gb": u.used_gb,
            "total_used_gb": u.total_used_gb,
            "quota_period": u.quota_period,
            "quota_period_days": u.quota_period_days,
            "quota_reset_anchor": u.quota_reset_anchor,
            "quota_last_reset": u.quota_last_reset,
            "quota_period_volume_gb": u.quota_period_volume_gb,
        }


def close_to(a, b, eps=1e-6):
    try:
        return abs(float(a) - float(b)) <= eps
    except (TypeError, ValueError):
        return False


# ------------------------------------------------- deterministic pause points
def install_select_pause(thread_name, on_read, resume):
    """Pause `thread_name` right AFTER its first SELECT from vpn_users.

    on_read() runs in that thread, then resume() blocks it until the competing
    operation says it may continue. Returns a function that removes the hook.
    """
    state = {"hit": False}

    def after_cursor_execute(conn, cursor, statement, parameters,
                             context, executemany):
        if threading.current_thread().name != thread_name or state["hit"]:
            return
        up = statement.lstrip().upper()
        if up.startswith("SELECT") and "FROM VPN_USERS" in up:
            state["hit"] = True
            on_read()
            resume()

    event.listen(db.engine, "after_cursor_execute", after_cursor_execute)
    return lambda: event.remove(db.engine, "after_cursor_execute",
                               after_cursor_execute)


def run_threads(*targets):
    threads = [threading.Thread(target=t, name=n) for n, t in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return [t.is_alive() for t in threads]


# ==========================================================================
# 1. two simultaneous usage increases
# ==========================================================================
print("\n== 1. two simultaneous usage increases ==")
reset_user(used=5, total=10)
bar = threading.Barrier(2)
remove = install_select_pause("patch_a", bar.wait, lambda: None)
remove_b = install_select_pause("patch_b", bar.wait, lambda: None)

errs = []


def patch_a():
    try:
        panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=2),
                                   _request(), ADMIN)
    except Exception as exc:  # noqa: BLE001
        errs.append(("a", repr(exc)))


def patch_b():
    try:
        panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=3),
                                   _request(), ADMIN)
    except Exception as exc:  # noqa: BLE001
        errs.append(("b", repr(exc)))


alive = run_threads(("patch_a", patch_a), ("patch_b", patch_b))
remove()
remove_b()
row = read_user()
check("both increases completed without an error", not errs and not any(alive),
      "%r alive=%r" % (errs, alive))
check("used_gb carries BOTH increases (5 + 2 + 3 = 10)",
      close_to(row["used_gb"], 10.0), row["used_gb"])
check("total_used_gb carries BOTH increases (10 + 2 + 3 = 15)",
      close_to(row["total_used_gb"], 15.0), row["total_used_gb"])

# ==========================================================================
# 2. usage increase concurrent with a periodic rollover
# ==========================================================================
print("\n== 2. usage increase concurrent with a periodic rollover ==")
reset_user(used=5, total=10, anchor_days=2, period="daily")
read_done = threading.Event()
roll_done = threading.Event()
remove = install_select_pause("patch", read_done.set,
                              lambda: roll_done.wait(30))
errs = []
roll_result = {}


def patch_vs_roll_patch():
    try:
        panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=2),
                                   _request(), ADMIN)
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))


def patch_vs_roll_roll():
    try:
        read_done.wait(30)
        with db.s() as s:
            u = s.get(VpnUser, _uid)
            roll_result["changed"] = panel._maybe_periodic_reset(s, u)
            if roll_result["changed"]:
                s.commit()
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))
    finally:
        roll_done.set()


alive = run_threads(("patch", patch_vs_roll_patch),
                    ("roll", patch_vs_roll_roll))
remove()
row = read_user()
check("the rollover claimed the boundary", roll_result.get("changed") is True,
      roll_result)
check("no error and no hung thread", not errs and not any(alive),
      "%r alive=%r" % (errs, alive))
check("used_gb is the post-rollover increase only (0 + 2 = 2)",
      close_to(row["used_gb"], 2.0), row["used_gb"])
check("total_used_gb kept the rolled 5 AND the increase (10 + 5 + 2 = 17)",
      close_to(row["total_used_gb"], 17.0), row["total_used_gb"])
check("the anchor advanced past now", row["quota_reset_anchor"] > utcnow(),
      row["quota_reset_anchor"])

# ==========================================================================
# 3. usage increase concurrent with a manual reset
# ==========================================================================
print("\n== 3. usage increase concurrent with a manual reset ==")
reset_user(used=5, total=10, anchor_days=0, period="daily")
reset_read = threading.Event()
patch_done = threading.Event()
remove = install_select_pause("reset", reset_read.set,
                              lambda: patch_done.wait(30))
errs = []


def reset_thread():
    try:
        panel._api_reset_usage_impl(_uid, _request("POST",
                                   "/api/users/%d/reset-usage" % _uid),
                                   ADMIN)
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))


def patch_thread():
    try:
        reset_read.wait(30)
        panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=2),
                                   _request(), ADMIN)
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))
    finally:
        patch_done.set()


alive = run_threads(("reset", reset_thread), ("patch", patch_thread))
remove()
row = read_user()
check("no error and no hung thread", not errs and not any(alive),
      "%r alive=%r" % (errs, alive))
# Effective order: the patch adds first (used 7, total 12), then the paused
# reset transfers the whole cycle (total 12 + 7 = 19, used 0). That is exactly
# the panel's established add-then-reset semantics (periodic_quota_test
# asserts the same doubling) - what matters here is that the reset's transfer
# is not overwritten by a stale total.
check("used_gb is zero because the reset committed last",
      close_to(row["used_gb"], 0.0), row["used_gb"])
check("the reset's transfer was not overwritten (12 + 7 = 19)",
      close_to(row["total_used_gb"], 19.0), row["total_used_gb"])

# ==========================================================================
# 4. two simultaneous rollover attempts
# ==========================================================================
print("\n== 4. two simultaneous rollover attempts ==")
reset_user(used=5, total=10, anchor_days=2, period="daily")
bar = threading.Barrier(2)
outcomes = []


def roll_once(tag):
    with db.s() as s:
        u = s.get(VpnUser, _uid)
        bar.wait(timeout=30)
        changed = panel._maybe_periodic_reset(s, u)
        if changed:
            s.commit()
        outcomes.append((tag, changed))


run_threads(("roll1", lambda: roll_once(1)), ("roll2", lambda: roll_once(2)))
row = read_user()
check("exactly one racer performed the rollover",
      sorted(c for _t, c in outcomes) == [False, True], outcomes)
check("used_gb zeroed once", close_to(row["used_gb"], 0.0), row["used_gb"])
check("total_used_gb moved exactly once (10 + 5 = 15)",
      close_to(row["total_used_gb"], 15.0), row["total_used_gb"])

# ==========================================================================
# 5. many concurrent rollover attempts (the /sub code path)
# ==========================================================================
print("\n== 5. many concurrent rollover attempts (the /sub code path) ==")
reset_user(used=5, total=10, anchor_days=2, period="daily")
N = 8
bar = threading.Barrier(N)
claims = []
errs = []


def many_roll():
    try:
        with db.s() as s:
            u = s.get(VpnUser, _uid)
            bar.wait(timeout=30)
            changed = panel._maybe_periodic_reset(s, u)
            if changed:
                s.commit()
            claims.append(changed)
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))


run_threads(*[("roll%d" % i, many_roll) for i in range(N)])
row = read_user()
check("%d concurrent rollovers produced no error" % N, not errs, errs[:2])
check("%d concurrent rollovers transferred the cycle EXACTLY once" % N,
      sum(1 for c in claims if c) == 1, claims)
check("total_used_gb is 15, not 15 x the number of racers",
      close_to(row["total_used_gb"], 15.0), row["total_used_gb"])

# ==========================================================================
# 5b. multiple concurrent /sub requests across a period boundary
# ==========================================================================
print("\n== 5b. concurrent /sub requests across a period boundary ==")
reset_user(used=5, total=10, anchor_days=2, period="daily", cap=100)


def _sub_request():
    path = "/sub/" + _plain_token
    # Browser UA: this isolated instance has no public domain configured, so
    # the link list would legitimately be empty and answer 422. The dashboard
    # branch still runs the SAME rollover and gate code this test is about.
    return Request({
        "type": "http", "method": "GET", "path": path,
        "raw_path": path.encode(), "query_string": b"",
        "headers": [(b"user-agent",
                     b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120"),
                    (b"host", b"127.0.0.1:8011")],
        "client": ("127.0.0.1", 5555), "server": ("127.0.0.1", 8011),
        "scheme": "http", "http_version": "1.1",
    })


sub_bar = threading.Barrier(6)
sub_codes = []
sub_errs = []


def fetch_sub():
    try:
        sub_bar.wait(timeout=30)
        resp = panel.subscription(_plain_token, _sub_request())
        sub_codes.append(getattr(resp, "status_code", 200))
    except Exception as exc:  # noqa: BLE001
        sub_errs.append(repr(exc))


run_threads(*[("sub%d" % i, fetch_sub) for i in range(6)])
row = read_user()
check("6 concurrent /sub fetches: no error", not sub_errs, sub_errs[:2])
check("6 concurrent /sub fetches: every one served",
      len(sub_codes) == 6 and all(c == 200 for c in sub_codes), sub_codes)
check("6 concurrent /sub fetches transferred the cycle exactly once",
      close_to(row["total_used_gb"], 15.0), row["total_used_gb"])
check("...and left used_gb zero", close_to(row["used_gb"], 0.0),
      row["used_gb"])

# ==========================================================================
# 6. repeated rollover attempts never duplicate lifetime accounting
# ==========================================================================
print("\n== 6. repeated rollover attempts never duplicate accounting ==")
reset_user(used=4, total=3, anchor_days=10, period="weekly")
moves = 0
for _ in range(25):
    with db.s() as s:
        u = s.get(VpnUser, _uid)
        if panel._maybe_periodic_reset(s, u):
            moves += 1
            s.commit()
row = read_user()
check("the first attempt rolled and the next 24 did nothing", moves == 1, moves)
check("lifetime moved once (3 + 4 = 7)", close_to(row["total_used_gb"], 7.0),
      row["total_used_gb"])
check("used stays zero", close_to(row["used_gb"], 0.0), row["used_gb"])

# ==========================================================================
# 7. a failed transaction leaves every quota field unchanged
# ==========================================================================
print("\n== 7. a failed transaction leaves every quota field unchanged ==")
reset_user(used=5, total=10, anchor_days=2, period="daily")
before = read_user()
st_err = None
try:
    # The usage mutation happens first; the bad group reference then aborts.
    panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=2,
                                                 group_id=999999),
                               _request(), ADMIN)
except Exception as exc:  # noqa: BLE001
    st_err = exc
after = read_user()
check("the patch failed on the bad group", st_err is not None, type(st_err).__name__)
check("used_gb/total_used_gb/quota fields all rolled back",
      after == before, "before=%r after=%r" % (before, after))

# ==========================================================================
# 8. absolute usage set racing with a rollover
# ==========================================================================
print("\n== 8. absolute usage set racing with a rollover ==")
reset_user(used=5, total=10, anchor_days=2, period="daily")
read_done = threading.Event()
roll_done = threading.Event()
remove = install_select_pause("patch", read_done.set,
                              lambda: roll_done.wait(30))
errs = []


def set_thread():
    try:
        panel._api_patch_user_impl(_uid, UserPatchIn(used_gb=8),
                                   _request(), ADMIN)
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))


def roll_thread2():
    try:
        read_done.wait(30)
        with db.s() as s:
            u = s.get(VpnUser, _uid)
            if panel._maybe_periodic_reset(s, u):
                s.commit()
    except Exception as exc:  # noqa: BLE001
        errs.append(repr(exc))
    finally:
        roll_done.set()


run_threads(("patch", set_thread), ("roll", roll_thread2))
remove()
row = read_user()
# The roll moved 5 into lifetime (total 15, used 0); the absolute set to 8
# then adds its growth over the CURRENT used (0) once: total 23, used 8.
check("the absolute set was not lost to the rollover",
      close_to(row["used_gb"], 8.0), row["used_gb"])
check("lifetime absorbed the growth exactly once (10 + 5 + 8 = 23)",
      close_to(row["total_used_gb"], 23.0), row["total_used_gb"])
check("no error", not errs, errs)

# ==========================================================================
# 9. the persisted counter the cap gate reads is exact
# ==========================================================================
print("\n== 9. the cap gate cannot be bypassed by a lost update ==")
reset_user(used=0, total=0, anchor_days=2, period="daily", cap=5)
bar = threading.Barrier(2)
remove = install_select_pause("patch_a", bar.wait, lambda: None)
remove_b = install_select_pause("patch_b", bar.wait, lambda: None)


def add_cap_a():
    panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=3),
                               _request(), ADMIN)


def add_cap_b():
    panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=3),
                               _request(), ADMIN)


run_threads(("patch_a", add_cap_a), ("patch_b", add_cap_b))
remove()
remove_b()
row = read_user()
gate_blocks = (row["quota_period"] and row["quota_period_volume_gb"]
               and row["quota_reset_anchor"] is not None
               and (row["used_gb"] or 0) + 1e-9 >= float(row["quota_period_volume_gb"]))
check("used_gb is the exact sum (3 + 3 = 6), not understated",
      close_to(row["used_gb"], 6.0), row["used_gb"])
check("the /sub periodic gate therefore blocks (6 >= 5)",
      bool(gate_blocks), row["used_gb"])

# ==========================================================================
# 10. every period kind still rolls correctly
# ==========================================================================
print("\n== 10. daily / weekly / monthly / custom roll correctly ==")
for period, days in (("daily", None), ("weekly", None),
                     ("monthly", None), ("custom", 7)):
    reset_user(used=2, total=1, anchor_days=40, period=period, days=days)
    with db.s() as s:
        u = s.get(VpnUser, _uid)
        changed = panel._maybe_periodic_reset(s, u)
        if changed:
            s.commit()
    row = read_user()
    check("%s: rolled once, lifetime 3, used 0, anchor in the future"
          % period,
          changed and close_to(row["total_used_gb"], 3.0)
          and close_to(row["used_gb"], 0.0)
          and row["quota_reset_anchor"] > utcnow(),
          "%r %r" % (changed, row["quota_reset_anchor"]))

# ==========================================================================
# 11. UTC and month-boundary arithmetic
# ==========================================================================
print("\n== 11. UTC and month-boundary arithmetic ==")
check("monthly clamps Jan 31 -> Feb 28 in a normal year",
      panel._periodic_step_boundary(datetime(2026, 1, 31, 10, 0),
                                    "monthly", None)
      == datetime(2026, 2, 28, 10, 0))
check("monthly clamps Jan 31 -> Feb 29 in a leap year",
      panel._periodic_step_boundary(datetime(2024, 1, 31, 10, 0),
                                    "monthly", None)
      == datetime(2024, 2, 29, 10, 0))
check("daily is exactly 24h on a UTC-naive value",
      panel._periodic_step_boundary(datetime(2026, 3, 1, 0, 0),
                                    "daily", None)
      == datetime(2026, 3, 2, 0, 0))
check("custom uses its day count",
      panel._periodic_step_boundary(datetime(2026, 3, 1, 0, 0),
                                    "custom", 5)
      == datetime(2026, 3, 6, 0, 0))
anchor = datetime(2026, 1, 31, 10, 0)
check("the clamp does not drift the time of day",
      panel._periodic_step_boundary(anchor, "monthly", None).hour == 10)

# ==========================================================================
# 12. a reseller cannot manipulate the counters
# ==========================================================================
print("\n== 12. a reseller cannot manipulate the counters ==")
reset_user(used=5, total=10)
with db.s() as s:
    _u = s.get(VpnUser, _uid)
    _u.owner_admin_id = _reseller_id
    s.commit()
before = read_user()
res_err = None
try:
    panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=5),
                               _request(), RESELLER)
except Exception as exc:  # noqa: BLE001
    res_err = exc
check("PATCH add_used_gb by a reseller is refused (403)",
      getattr(res_err, "status_code", None) == 403,
      repr(res_err))
check("and nothing was written", read_user() == before)
check("the RBAC matrix keeps reset-usage away from resellers",
      panel.rbac.role_allows("reseller", "POST",
                             "/api/users/1/reset-usage") is False)
check("and keeps the PATCH usage route on the owner/admin side",
      panel.rbac.role_allows("reseller", "PATCH", "/api/users/1") is True
      and panel.rbac.role_allows("viewer", "PATCH", "/api/users/1") is False)

# ==========================================================================
# 13. the API contract of the usage fields is unchanged
# ==========================================================================
print("\n== 13. the API contract of the usage fields is unchanged ==")
reset_user(used=1, total=2)
out = panel._api_patch_user_impl(_uid, UserPatchIn(add_used_gb=1),
                                 _request(), ADMIN)
for key in ("id", "username", "used_gb", "total_used_gb", "quota_period",
            "quota_reset_anchor", "quota_last_reset",
            "quota_period_volume_gb"):
    check("PATCH still returns %s" % key, key in out, sorted(out)[:12])
check("and the returned counters are the committed ones",
      close_to(out.get("used_gb"), 2.0)
      and close_to(out.get("total_used_gb"), 3.0),
      "%r %r" % (out.get("used_gb"), out.get("total_used_gb")))

# ---------------------------------------------------------------- teardown
shutil.rmtree(WORK, ignore_errors=True)
n = sum(1 for _k, v in ok if v)
print()
print("=== %d/%d ===" % (n, len(ok)))
sys.exit(0 if n == len(ok) else 1)
