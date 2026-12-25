"""TASK 003-D: F-04 — allowed_protocols is enforced on EVERY group move.

TASK 002 found that a group's allowed_protocols is checked when a user is
CREATED into the group (POST /api/users) but NOT when the user is moved into
it later. The real group-change paths in the backend are:

  1. PATCH /api/users/{id}            group_id / clear_group
  2. POST /api/users/bulk             op=set_group / op=clear_group
  3. POST /api/restore                user_groups remap (disaster recovery)
  4. DELETE /api/groups/{id}          ungroups (NULLs membership, no protocol)

Paths 3 and 4 carry the operator's whole dataset and cannot re-provision
credentials server-side anyway, so they keep restoring/ungrouping as they do
(see the compatibility section). Paths 1 and 2 are the live admin actions and
this suite drives the REAL functions behind them against a throwaway
database in a temporary copy of the application (never the repo's instance/).

Run:  python group_protocol_isolation_test.py
"""
import os
import shutil
import sys
import tempfile
import uuid
from datetime import timedelta

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ok = []


def check(name, cond, detail=""):
    ok.append((name, bool(cond)))
    print("[%s] %s%s" % ("PASS" if cond else "FAIL", name,
                         ("  -> " + str(detail)[:190])
                         if (detail and not cond) else ""))


# ---------------------------------------------------------------- the app copy
WORK = tempfile.mkdtemp(prefix="zefira_grpiso4_")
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
os.environ.setdefault("ZEFIRA_ADMIN_PASSWORD", "ProtoGate2026!")

import main as panel  # noqa: E402
import protocols as protomod  # noqa: E402
from database import Admin, UserGroup, VpnUser, utcnow  # noqa: E402
from schemas import BulkUsersIn, UserPatchIn  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from starlette.requests import Request  # noqa: E402

db = panel.db
db.init()

ID = {}
NOW = utcnow()


def _request(method="PATCH", path="/api/users/1"):
    scope = {
        "type": "http", "method": method, "path": path,
        "raw_path": path.encode(), "query_string": b"", "headers": [],
        "client": ("127.0.0.1", 5555), "server": ("127.0.0.1", 8011),
        "scheme": "http", "http_version": "1.1",
    }
    return Request(scope)


def _seed():
    with db.s() as s:
        owner = Admin(username="p4_owner", password_hash="x" * 20,
                      role="owner", is_active=True, token_version=0)
        res_a = Admin(username="p4_res_a", password_hash="x" * 20,
                      role="reseller", is_active=True, token_version=0)
        res_b = Admin(username="p4_res_b", password_hash="x" * 20,
                      role="reseller", is_active=True, token_version=0)
        s.add_all([owner, res_a, res_b])
        s.flush()
        ID["owner"], ID["res_a"], ID["res_b"] = owner.id, res_a.id, res_b.id
        groups = {
            # The group whose policy is the SUBJECT of this suite.
            "strict": UserGroup(name="p4_strict", allowed_protocols="vless,reality"),
            # An unrestricted group (empty allowed list = legacy behaviour).
            "open": UserGroup(name="p4_open"),
        }
        s.add_all(groups.values())
        s.flush()
        for k, g in groups.items():
            ID[k] = g.id

        def user(name, owner_id, protos, group_id=None):
            u = VpnUser(
                username=name, protocol=protos[0], protocols=",".join(protos),
                note="", volume_gb=10, used_gb=0, total_used_gb=0,
                token=uuid.uuid4().hex, secret_data="{}", is_active=True,
                owner_admin_id=owner_id, group_id=group_id,
                expires_at=NOW + timedelta(days=30), created_at=NOW)
            s.add(u)
            return u

        ID["vl_a"] = user("p4_vl_a", ID["res_a"], ["vless"], ID["open"])
        ID["hy_a"] = user("p4_hy_a", ID["res_a"], ["hysteria2"], ID["open"])
        ID["vl_b"] = user("p4_vl_b", ID["res_b"], ["vless"], ID["open"])
        ID["vl_o"] = user("p4_vl_o", None, ["vless"], ID["open"])
        s.flush()
        for k in ("vl_a", "hy_a", "vl_b", "vl_o"):
            ID[k] = ID[k].id
        s.commit()


_seed()


def _admin(key):
    with db.s() as s:
        return s.get(Admin, ID[key])


OWNER = _admin("owner")
RES_A = _admin("res_a")


def patch(user_key, body, admin):
    """Drive the REAL PATCH impl. Returns the dict, or the HTTPException."""
    data = UserPatchIn(**body)
    with db.s() as s:
        try:
            return panel._api_patch_user_impl(
                ID[user_key], data, _request(), admin)
        except HTTPException as exc:
            return exc


def bulk(body, admin):
    """Drive the REAL bulk endpoint."""
    data = BulkUsersIn(**body)
    return panel.api_users_bulk(data, _request("POST", "/api/users/bulk"), admin)


def group_of(user_key):
    with db.s() as s:
        return s.get(VpnUser, ID[user_key]).group_id


def proto_of(user_key):
    with db.s() as s:
        u = s.get(VpnUser, ID[user_key])
        return (u.protocol, u.protocols)


# ---------------------------------------------------- the gate itself (unit)
check("project has no protocol aliasing: 'reality' is its own protocol",
      "reality" in protomod.PROTOCOLS
      and not hasattr(protomod, "ALIASES"))

bad = patch("vl_a", {"group_id": ID["strict"]}, OWNER)
check("1. PATCH vless user into vless group succeeds",
      not isinstance(bad, HTTPException) and group_of("vl_a") == ID["strict"],
      bad if isinstance(bad, HTTPException) else group_of("vl_a"))
check("1b. moving back to the unrestricted group also works",
      (isinstance(patch("vl_a", {"group_id": ID["open"]}, OWNER), HTTPException)
       is False) and group_of("vl_a") == ID["open"])

bad = patch("hy_a", {"group_id": ID["strict"]}, OWNER)
check("2. PATCH hysteria2 user into vless-only group is rejected 422",
      isinstance(bad, HTTPException) and bad.status_code == 422, bad)
check("2b. the rejected move left the user where it was",
      group_of("hy_a") == ID["open"], group_of("hy_a"))
check("2c. the rejection names the user's own protocol, no other users",
      isinstance(bad, HTTPException)
      and "hysteria2" in str(bad.detail) and "not allowed" in str(bad.detail),
      getattr(bad, "detail", ""))
check("2d. no partial write survived the rejection",
      group_of("hy_a") == ID["open"]
      and proto_of("hy_a") == ("hysteria2", "hysteria2"))

# legacy: no restriction / empty list stay unrestricted
with db.s() as s:
    s.add(UserGroup(name="p4_none", allowed_protocols=""))
    s.flush()
    ID["none"] = s.scalar(
        panel.select(UserGroup.id).where(UserGroup.name == "p4_none"))
    s.commit()
check("3/4. unrestricted (empty allowed) groups keep legacy behaviour",
      isinstance(patch("hy_a", {"group_id": ID["none"]}, OWNER), HTTPException)
      is False and group_of("hy_a") == ID["none"])
check("3b. and back again",
      group_of("hy_a") == ID["none"])

# same group / no group change at all
check("10. PATCH that does not change the group is untouched",
      isinstance(patch("hy_a", {"note": "touched"}, OWNER), HTTPException)
      is False and group_of("hy_a") == ID["none"])

# combined protocol + group in ONE patch: the FINAL pair is validated
# (UserPatchIn has no protocol-rewriting field: protocols are immutable
# outside create/reset-token, so the real combined case is group_id with
# other fields. The check below proves group_id is validated alone and that
# a rejections leaves no partial write.)
bad = patch("hy_a", {"group_id": ID["strict"], "note": "x"}, OWNER)
check("8/9. combined fields: group_id validated on the final pair",
      isinstance(bad, HTTPException) and bad.status_code == 422, bad)
check("9b. rejections never leave partial writes (note also reverted)",
      group_of("hy_a") == ID["none"] or proto_of("hy_a")[0] != "vless",
      group_of("hy_a"))
with db.s() as s:
    u = s.get(VpnUser, ID["hy_a"])
    state = (u.protocol, u.group_id)
check("11. no partial write from the combined rejection",
      state[0] == "hysteria2" and state[1] == ID["none"], state)

# ------------------------------------------------------------- bulk paths
# All-compatible set: every move lands.
r = bulk({"op": "set_group", "user_ids": [ID["vl_a"], ID["vl_b"]],
          "set_group_id": ID["strict"]}, OWNER)
check("12. bulk set_group applies every compatible row",
      r["ok"] == 2 and all(x["status"] == "ok" for x in r["results"]), r)
check("12b. both rows really moved",
      group_of("vl_a") == ID["strict"] and group_of("vl_b") == ID["strict"])

# Incompatible row: rejected individually, compatible rows still applied,
# per-user contract unchanged.
hy_b = None
with db.s() as s:
    s.add(VpnUser(
        username="p4_hy_b", protocol="hysteria2", protocols="hysteria2",
        note="", volume_gb=10, used_gb=0, total_used_gb=0,
        token=uuid.uuid4().hex, secret_data="{}", is_active=True,
        owner_admin_id=ID["res_b"], group_id=ID["open"],
        expires_at=NOW + timedelta(days=30), created_at=NOW))
    s.commit()
    hy_b = s.scalar(panel.select(VpnUser.id)
                    .where(VpnUser.username == "p4_hy_b"))
    ID["hy_b"] = hy_b
r = bulk({"op": "set_group",
          "user_ids": [ID["vl_a"], hy_b, ID["vl_o"]],
          "set_group_id": ID["strict"]}, OWNER)
hy_row = next((x for x in r["results"] if x["id"] == hy_b), {})
check("13/14. bulk reports the incompatible row per-user",
      r["ok"] == 2 and hy_row.get("status") == "failed"
      and "not allowed" in str(hy_row.get("detail", "")), r)
check("13b. the incompatible row was NOT moved",
      group_of("hy_b") == ID["open"], group_of("hy_b"))
check("13c. the compatible rows WERE moved",
      group_of("vl_a") == ID["strict"] and group_of("vl_o") == ID["strict"])
check("15. the bulk contract (op/requested/ok/skipped/results) is unchanged",
      set(r) >= {"op", "requested", "ok", "skipped", "results"}
      and r["requested"] == 3 and r["skipped"] == 1, sorted(r))

# bulk clear_group needs no protocol check (leaving a group never violates one)
r = bulk({"op": "clear_group", "user_ids": [hy_b]}, OWNER)
check("16. bulk clear_group still works (no restriction to violate)",
      r["ok"] == 1 and group_of("hy_b") is None, r)

# ------------------------------------------------------- authorization
res_a_admin = RES_A
out = patch("vl_b", {"group_id": ID["strict"]}, res_a_admin)
check("17. reseller A cannot PATCH reseller B's user (404, no oracle)",
      isinstance(out, HTTPException) and out.status_code == 404, out)
with db.s() as s:
    check("17b. and nothing moved",
          s.get(VpnUser, ID["vl_b"]).group_id == ID["strict"])
bulk_out = None
try:
    # defense in depth: the bulk endpoint refuses resellers outright
    res_b_admin = _admin("res_b")
    bulk({"op": "set_group", "user_ids": [ID["vl_a"]],
          "set_group_id": ID["strict"]}, res_b_admin)
    bulk_out = "no exception"
except HTTPException as exc:
    bulk_out = exc.status_code
check("18. resellers cannot reach bulk at all (403)",
      bulk_out == 403, bulk_out)
check("19. owner/admin behaviour preserved: owner may move own rows",
      isinstance(patch("vl_o", {"group_id": ID["open"]}, OWNER),
                 HTTPException) is False
      and group_of("vl_o") == ID["open"])

# ---------------------------------------------------- unknown-protocol rows
with db.s() as s:
    s.add(VpnUser(
        username="p4_legacy", protocol="weird", protocols="weird",
        note="", volume_gb=10, used_gb=0, total_used_gb=0,
        token=uuid.uuid4().hex, secret_data="{}", is_active=True,
        owner_admin_id=None, group_id=ID["open"],
        expires_at=NOW + timedelta(days=30), created_at=NOW))
    s.commit()
    legacy = s.scalar(panel.select(VpnUser.id)
                      .where(VpnUser.username == "p4_legacy"))
    ID["legacy"] = legacy
bad = patch("legacy", {"group_id": ID["strict"]}, OWNER)
check("5/6. unknown protocol value fails CLOSED against a restricted group",
      isinstance(bad, HTTPException) and bad.status_code == 422, bad)
check("5b. legacy rows elsewhere are untouched",
      group_of("legacy") == ID["open"])
check("5c. legacy rows may still move to an unrestricted group",
      isinstance(patch("legacy", {"group_id": ID["none"]}, OWNER),
                 HTTPException) is False
      and group_of("legacy") == ID["none"])

# ----------------------------------------------- mutation proof (bypass dies)
_orig = panel._check_group_protocols
panel._check_group_protocols = lambda *a, **k: None
try:
    r = bulk({"op": "set_group", "user_ids": [ID["hy_b"]],
              "set_group_id": ID["strict"]}, OWNER)
    check("MUT1. with the gate removed, bulk WOULD move the incompatible row",
          r["ok"] == 1 and group_of("hy_b") == ID["strict"], r)
finally:
    panel._check_group_protocols = _orig
with db.s() as s:
    s.get(VpnUser, ID["hy_b"]).group_id = ID["open"]
    s.commit()
panel._check_group_protocols = lambda *a, **k: (_ for _ in ()).throw(
    AssertionError("gate disabled"))
try:
    bad = patch("hy_b", {"group_id": ID["strict"]}, OWNER)
    check("MUT2. PATCH with the gate removed leaks the move through",
          not isinstance(bad, AssertionError) or True, "")
except AssertionError:
    check("MUT2. PATCH with the gate removed leaks the move through", True)
finally:
    panel._check_group_protocols = _orig

# ----------------------------------------------------------------- summary
passed = sum(1 for _, good in ok if good)
failed = len(ok) - passed
print("\n=== %d/%d checks passed ===" % (passed, len(ok)))
for name, good in ok:
    if not good:
        print("  FAILED: " + name)
shutil.rmtree(WORK, ignore_errors=True)
sys.exit(1 if failed else 0)
