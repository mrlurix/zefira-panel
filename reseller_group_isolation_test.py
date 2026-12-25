"""TASK 003-C: reseller group statistics are ownership-scoped (F-03).

The TASK 002 audit found that GET /api/groups returned GLOBAL per-group
counters (total/active/expired users, volume and usage sums) to every role
allowed to read groups - including resellers, whose whole API surface is
otherwise limited to their own customers. Reseller A could therefore infer
how many customers, and how much volume/usage, reseller B and the platform
had in each group.

This suite seeds a throwaway database in a temporary copy of the application
(never the repo's instance/) with synthetic admins, groups and users, then
calls the REAL api_groups_list function as each role and asserts:

  * reseller counters contain only rows with owner_admin_id == that reseller
  * owner/admin counters are unchanged (global)
  * platform-owned rows (owner_admin_id NULL) are absent from reseller views
  * group metadata stays global and identical for every reader
  * group filtering and pagination on /api/users stay ownership-scoped
  * there is no group-detail endpoint that could leak the global counters
  * GET /api/groups runs a CONSTANT number of SELECTs (no N+1 per group)
  * dropping the scope makes the leak reappear (mutation proof)
  * the UI renders the API counters instead of computing its own

Run:  python reseller_group_isolation_test.py
"""
import os
import re
import shutil
import sys
import tempfile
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
WORK = tempfile.mkdtemp(prefix="zefira_grpiso_")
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
os.environ.setdefault("ZEFIRA_ADMIN_PASSWORD", "GroupIso2026!")

import main as panel  # noqa: E402
import rbac  # noqa: E402
from database import Admin, UserGroup, VpnUser, utcnow  # noqa: E402
from sqlalchemy import event  # noqa: E402
from starlette.requests import Request  # noqa: E402

db = panel.db
db.init()

NOW = utcnow()
ID = {}


def _request(method="GET", path="/api/groups"):
    scope = {
        "type": "http", "method": method, "path": path,
        "raw_path": path.encode(), "query_string": b"", "headers": [],
        "client": ("127.0.0.1", 5555), "server": ("127.0.0.1", 8011),
        "scheme": "http", "http_version": "1.1",
    }
    return Request(scope)


def _seed():
    with db.s() as s:
        admins = {
            "owner": Admin(username="iso_owner", password_hash="x" * 20,
                           role="owner", is_active=True, token_version=0),
            "admin": Admin(username="iso_admin", password_hash="x" * 20,
                           role="admin", is_active=True, token_version=0),
            "support": Admin(username="iso_support", password_hash="x" * 20,
                             role="support", is_active=True, token_version=0),
            "viewer": Admin(username="iso_viewer", password_hash="x" * 20,
                            role="viewer", is_active=True, token_version=0),
            "res_a": Admin(username="iso_res_a", password_hash="x" * 20,
                           role="reseller", is_active=True, token_version=0),
            "res_b": Admin(username="iso_res_b", password_hash="x" * 20,
                           role="reseller", is_active=True, token_version=0),
        }
        s.add_all(admins.values())
        s.flush()
        for k, a in admins.items():
            ID[k] = a.id
        groups = {name: UserGroup(name=name)
                  for name in ("iso_g1", "iso_g2", "iso_empty", "iso_edge")}
        s.add_all(groups.values())
        s.flush()
        for k, g in groups.items():
            ID[k] = g.id

        def user(name, owner, group, *, active=True, days=30, vol=10.0,
                 used=1.0, pending=False, expires=None):
            s.add(VpnUser(
                username=name, protocol="vless", protocols="vless", note="",
                volume_gb=vol, used_gb=used, total_used_gb=used,
                token=uuid.uuid4().hex, secret_data="{}", is_active=active,
                owner_admin_id=owner, group_id=group,
                start_on_first_use=pending,
                expires_at=(expires if expires is not None else
                            datetime(2098, 6, 1) if pending
                            else NOW + timedelta(days=days)),
                created_at=NOW))

        # Reseller A: three in g1 (active / disabled / expired), one pending in g2.
        user("iso_a1", ID["res_a"], ID["iso_g1"], vol=10, used=1)
        user("iso_a2", ID["res_a"], ID["iso_g1"], active=False, vol=20, used=2)
        user("iso_a3", ID["res_a"], ID["iso_g1"], days=-1, vol=30, used=3)
        user("iso_a4", ID["res_a"], ID["iso_g2"], pending=True, vol=40, used=4)
        # Reseller B.
        user("iso_b1", ID["res_b"], ID["iso_g1"], vol=50, used=5)
        user("iso_b2", ID["res_b"], ID["iso_g2"], vol=60, used=6)
        # Platform-owned customers: owner_admin_id NULL (same representation
        # as "no reseller owner", so both cases are covered by these rows).
        user("iso_p1", None, ID["iso_g1"], vol=70, used=7)
        user("iso_p2", None, ID["iso_g2"], vol=80, used=8)
        # Pending-start boundary: the far-future sentinel is a YEAR comparison
        # in Python; the scoped query expresses it as a datetime cutoff.
        user("iso_e1", None, ID["iso_edge"], pending=True,
             expires=datetime(2098, 1, 1), vol=1, used=0.5)
        user("iso_e2", None, ID["iso_edge"], expires=datetime(2098, 1, 1),
             vol=1, used=0.5)
        user("iso_e3", None, ID["iso_edge"], pending=True,
             expires=NOW + timedelta(days=30), vol=1, used=0.5)
        s.commit()


_seed()

COUNTERS = ("total_users", "active_users", "expired_users", "volume_gb", "used_gb")


def list_groups(admin_key):
    with db.s() as s:
        admin = s.get(Admin, ID[admin_key])
        return panel.api_groups_list(admin=admin)


def by_name(rows):
    return {g["name"]: g for g in rows}


def counters(row):
    return {k: row.get(k) for k in COUNTERS}


def list_users(admin_key, **kw):
    with db.s() as s:
        admin = s.get(Admin, ID[admin_key])
        return panel.api_users(request=_request("GET", "/api/users"),
                               admin=admin, **kw)


def authorize(admin_key, method="GET", path="/api/groups"):
    with db.s() as s:
        admin = s.get(Admin, ID[admin_key])
        try:
            panel._authorize(admin, _request(method, path))
            return 200
        except panel.HTTPException as exc:
            return exc.status_code


OWNER = by_name(list_groups("owner"))
ADMIN = by_name(list_groups("admin"))
RA = by_name(list_groups("res_a"))
RB = by_name(list_groups("res_b"))

ZERO = {"total_users": 0, "active_users": 0, "expired_users": 0,
        "volume_gb": 0.0, "used_gb": 0.0}

# ---------------------------------------------------------- F-03 reproduction
# The counts the pre-fix code returned to EVERY caller (the unscoped view).
GLOBAL = {
    "iso_g1": {"total_users": 5, "active_users": 3, "expired_users": 1,
               "volume_gb": 180.0, "used_gb": 18.0},
    "iso_g2": {"total_users": 3, "active_users": 2, "expired_users": 0,
               "volume_gb": 180.0, "used_gb": 18.0},
    "iso_empty": dict(ZERO),
}
A_VIEW = {
    "iso_g1": {"total_users": 3, "active_users": 1, "expired_users": 1,
               "volume_gb": 60.0, "used_gb": 6.0},
    "iso_g2": {"total_users": 1, "active_users": 0, "expired_users": 0,
               "volume_gb": 40.0, "used_gb": 4.0},
    "iso_empty": dict(ZERO),
}
B_VIEW = {
    "iso_g1": {"total_users": 1, "active_users": 1, "expired_users": 0,
               "volume_gb": 50.0, "used_gb": 5.0},
    "iso_g2": {"total_users": 1, "active_users": 1, "expired_users": 0,
               "volume_gb": 60.0, "used_gb": 6.0},
    "iso_empty": dict(ZERO),
}

check("F-03 baseline: global g1 aggregates 5 users / 180 GB",
      counters(OWNER["iso_g1"]) == GLOBAL["iso_g1"], counters(OWNER["iso_g1"]))
check("reseller A's g1 view is no longer the global one (5 -> 3 users)",
      counters(RA["iso_g1"]) == A_VIEW["iso_g1"], counters(RA["iso_g1"]))
check("reseller B's g1 view is no longer the global one (5 -> 1 user)",
      counters(RB["iso_g1"]) == B_VIEW["iso_g1"], counters(RB["iso_g1"]))

# ------------------------------------------------------- per-role exact counts
check("owner keeps the global counters (g1)", counters(OWNER["iso_g1"]) == GLOBAL["iso_g1"])
check("owner keeps the global counters (g2)", counters(OWNER["iso_g2"]) == GLOBAL["iso_g2"])
check("admin keeps the global counters (g1)", counters(ADMIN["iso_g1"]) == GLOBAL["iso_g1"])
check("admin keeps the global counters (g2)", counters(ADMIN["iso_g2"]) == GLOBAL["iso_g2"])
check("reseller A sees only its own g1 rows", counters(RA["iso_g1"]) == A_VIEW["iso_g1"])
check("reseller A sees only its own g2 rows (pending excluded from active)",
      counters(RA["iso_g2"]) == A_VIEW["iso_g2"], counters(RA["iso_g2"]))
check("reseller B sees only its own g1 rows", counters(RB["iso_g1"]) == B_VIEW["iso_g1"])
check("reseller B sees only its own g2 rows", counters(RB["iso_g2"]) == B_VIEW["iso_g2"])

# ------------------------------------------- no cross-reseller inference
check("A cannot infer B's g1 count (3 vs B's 1)",
      RA["iso_g1"]["total_users"] == 3 and RB["iso_g1"]["total_users"] == 1)
check("B cannot infer A's g1 count (1 vs A's 3)",
      RB["iso_g1"]["total_users"] == 1 and RA["iso_g1"]["total_users"] == 3)
check("A cannot infer B's volume (60 vs B's 50, global 180)",
      RA["iso_g1"]["volume_gb"] == 60.0 and RB["iso_g1"]["volume_gb"] == 50.0
      and OWNER["iso_g1"]["volume_gb"] == 180.0)
check("A cannot infer B's usage (6 vs B's 5, global 18)",
      RA["iso_g1"]["used_gb"] == 6.0 and RB["iso_g1"]["used_gb"] == 5.0
      and OWNER["iso_g1"]["used_gb"] == 18.0)

# ------------------------------- platform-owned / unowned rows are excluded
sum_a = sum(g["total_users"] for g in RA.values())
sum_b = sum(g["total_users"] for g in RB.values())
sum_all = sum(g["total_users"] for g in OWNER.values())
check("platform-owned users (owner_admin_id NULL) are in the owner view",
      sum_all == 11, sum_all)
check("platform-owned / unowned users are not counted for A (4 owned)",
      sum_a == 4, sum_a)
check("platform-owned / unowned users are not counted for B (2 owned)",
      sum_b == 2, sum_b)
check("A + B never reconstructs the platform total (4 + 2 < 11)",
      sum_a + sum_b < sum_all, (sum_a, sum_b, sum_all))

# --------------------------------------------- group boundary is respected
check("a user in g2 is not counted in g1 for A",
      RA["iso_g1"]["total_users"] == 3 and A_VIEW["iso_g1"]["total_users"] == 3
      and RA["iso_g2"]["total_users"] == 1)
check("empty group returns zero counters for every reader",
      counters(RA["iso_empty"]) == ZERO
      and counters(RB["iso_empty"]) == ZERO
      and counters(OWNER["iso_empty"]) == ZERO)
check("pending-start boundary matches the old year>=2098 rule exactly",
      counters(OWNER["iso_edge"]) == {"total_users": 3, "active_users": 2,
                                      "expired_users": 0, "volume_gb": 3.0,
                                      "used_gb": 1.5},
      counters(OWNER["iso_edge"]))
check("a reseller sees zeros for a group it owns nobody in",
      counters(RA["iso_edge"]) == ZERO, counters(RA["iso_edge"]))

# ------------------------------------------------------ metadata compatibility
META_KEYS = ("id", "name", "note", "default_protocols", "allowed_protocols",
             "default_volume_gb", "default_days", "default_device_limit",
             "allowed_node_ids", "quota_period", "quota_period_volume_gb",
             "created_at")
same_meta = all(
    {k: v for k, v in OWNER[n].items() if k not in COUNTERS}
    == {k: v for k, v in RA[n].items() if k not in COUNTERS}
    for n in OWNER)
check("group metadata is global and identical for owner and reseller A",
      same_meta)
check("every documented metadata field is still present",
      all(set(META_KEYS) <= set(OWNER[n]) for n in OWNER))
check("reseller still sees every group (metadata is not filtered)",
      len(RA) == len(OWNER) == 4, (len(RA), len(OWNER)))
check("response shape is backward compatible (metadata + counters)",
      all(set(COUNTERS) <= set(RA[n]) for n in RA)
      and all(isinstance(RA[n][k], (int, float))
              for n in RA for k in COUNTERS))

# ------------------------------------- filtering / pagination stays scoped
flt = list_users("res_a", group_id=ID["iso_g1"])
check("group filter on /api/users stays ownership-scoped",
      flt["total"] == 3
      and all(it["owner_admin_id"] == ID["res_a"] for it in flt["items"])
      and all(it["group_id"] == ID["iso_g1"] for it in flt["items"]),
      (flt["total"], [it["username"] for it in flt["items"]]))
page1 = list_users("res_a", limit=2, offset=0)
page2 = list_users("res_a", limit=2, offset=2)
names = {it["username"] for it in page1["items"] + page2["items"]}
check("pagination on /api/users stays ownership-scoped",
      page1["total"] == page2["total"] == 4
      and names == {"iso_a1", "iso_a2", "iso_a3", "iso_a4"}, names)
check("pagination never exposes another reseller's or platform rows",
      all(it["owner_admin_id"] == ID["res_a"]
          for it in page1["items"] + page2["items"]))
q = list_users("res_a", q="iso_a")
check("search stays ownership-scoped",
      q["total"] == 4
      and all(it["owner_admin_id"] == ID["res_a"] for it in q["items"]),
      q["total"])
q_other = list_users("res_a", q="iso_b")
check("search cannot see another reseller's rows",
      q_other["total"] == 0, q_other["total"])

# ----------------------------------------------- authorization / route surface
grp_routes = set()
for r in panel.app.routes:
    p = getattr(r, "path", "")
    if p.startswith("/api/groups"):
        for m in (getattr(r, "methods", None) or ()):
            grp_routes.add((m, p))
check("no group-detail endpoint exists that could leak global counters",
      ("GET", "/api/groups/{group_id}") not in grp_routes, sorted(grp_routes))
check("group route surface is unchanged",
      {p for _, p in grp_routes} == {"/api/groups", "/api/groups/{group_id}"},
      sorted(grp_routes))
check("support is still denied GET /api/groups",
      authorize("support") == 403)
check("viewer is still denied GET /api/groups",
      authorize("viewer") == 403)
check("reseller still allowed GET /api/groups",
      authorize("res_a") == 200)
for meth in ("POST", "PATCH", "DELETE"):
    check("reseller still denied %s /api/groups" % meth,
          not rbac.role_allows("reseller", meth,
                               "/api/groups" if meth == "POST"
                               else "/api/groups/1"))

# ------------------------------------------------------------- query count
sel = []


def _on_exec(conn, cursor, statement, parameters, context, executemany):
    if statement.lstrip().upper().startswith("SELECT"):
        sel.append(statement)


event.listen(db.engine, "before_cursor_execute", _on_exec)
try:
    with db.s() as s:
        ra_admin = s.get(Admin, ID["res_a"])
    del sel[:]
    panel.api_groups_list(admin=ra_admin)
    n_small = len([x for x in sel if re.search(r"\bFROM\b", x, re.I)])
    with db.s() as s:
        for i in range(7):
            s.add(UserGroup(name="iso_extra_%d" % i))
        s.commit()
    del sel[:]
    panel.api_groups_list(admin=ra_admin)
    n_large = len([x for x in sel if re.search(r"\bFROM\b", x, re.I)])
finally:
    event.remove(db.engine, "before_cursor_execute", _on_exec)
check("no N+1: 2 SELECTs (groups + one aggregate) whatever the group count",
      n_small == 2 and n_large == 2, (n_small, n_large, sel))

# ------------------------------------------------------------ mutation proof
_orig_scope = panel._reseller_scope
panel._reseller_scope = lambda admin: None
try:
    leak = by_name(list_groups("res_a"))
finally:
    panel._reseller_scope = _orig_scope
check("mutation proof: dropping the scope restores the global leak",
      counters(leak["iso_g1"]) == GLOBAL["iso_g1"], counters(leak["iso_g1"]))

# ------------------------------------------------------------------ UI check
with open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8") as fh:
    appjs = fh.read()
start = appjs.find("async function loadGroups()")
end = appjs.find("function _fill_group_proto_grid", start)
section = appjs[start:end] if start >= 0 and end > start else ""
check("UI renders API counters and computes no global totals itself",
      'api("/api/groups")' in section
      and "g.total_users" in section and "g.active_users" in section
      and "g.expired_users" in section
      and 'api("/api/users' not in section,
      section[:120])

# -------------------------------------------------------------------- summary
passed = sum(1 for _, good in ok if good)
failed = len(ok) - passed
print("\n=== %d/%d checks passed ===" % (passed, len(ok)))
for name, good in ok:
    if not good:
        print("  FAILED: " + name)
shutil.rmtree(WORK, ignore_errors=True)
sys.exit(1 if failed else 0)
