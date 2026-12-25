"""A backup must restore EVERYTHING it exported (TASK 003-A / audit F-01).

The v10 backup exports the TASK 001 state - reseller ownership, group
membership, lifetime usage and the periodic-quota cycle - plus the whole
user_groups table. The v9 restore ignored all of it: it rebuilt each customer
from the legacy fields alone, so after a disaster-recovery restore every
reseller-owned customer became panel-level, every group membership vanished
and every periodic quota was gone. Measured before the fix (isolated server,
throwaway DB):

    BEFORE: owner=2 group=1 quota=weekly/5GB anchor=...
    AFTER : owner=None group=None quota='' volume=None anchor=None

This suite is a live round trip on a COPY of the application and the instance
directory, so the real database is never touched. It checks:

  1. the exported document carries the fields and the user_groups section
  2. a full backup -> restore -> compare round trip preserves them exactly
  3. group references resolve by NAME across an id collision (the group was
     deleted and recreated, so its id changed)
  4. an existing same-name group is updated, an unrelated group is untouched
  5. every failure mode is explicit and leaves the panel unchanged:
     unsupported future version, duplicate group names, a user referencing a
     missing group, a missing admin mapping, a reseller that does not exist
  6. a legacy (v9) backup with none of the new fields still restores
"""

import http.cookiejar
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ok = []


def check(name, cond, detail=""):
    ok.append((name, bool(cond)))
    print("[%s] %s%s" % ("PASS" if cond else "FAIL", name,
                         ("  -> " + str(detail)[:190])
                         if (detail and not cond) else ""))


WORK = tempfile.mkdtemp(prefix="zefira_integrity_")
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
shutil.copytree(os.path.join(ROOT, "instance"), os.path.join(APP, "instance"),
                dirs_exist_ok=True)

PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")
PORT = 8221
BASE = "http://127.0.0.1:%d" % PORT
PW = "kf0MrM3rm0GLg47x"
SUF = uuid.uuid4().hex[:6]
OPENER = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(method, path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    h = dict(headers or {})
    h.setdefault("X-Requested-With", "XMLHttpRequest")
    if data is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=h,
                                 method=method)
    try:
        with OPENER.open(req, timeout=180) as r:
            raw = r.read()
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode("utf-8", "replace")


def login():
    """A successful restore revokes every session, so log in again."""
    call("POST", "/api/login", {"username": "admin", "password": PW},
         {"X-Requested-With": "XMLHttpRequest"})
    for handler in OPENER.handlers:
        jar = getattr(handler, "cookiejar", None)
        if jar:
            for cookie in jar:
                if cookie.name == "zefira_session":
                    return {"Cookie": "zefira_session=" + cookie.value,
                            "X-Requested-With": "XMLHttpRequest"}
    return {"X-Requested-With": "XMLHttpRequest"}


def restore(payload, ch):
    body = dict(payload)
    body["zefira_backup"] = True
    body["password_confirm"] = PW
    return call("POST", "/api/restore", body, ch)


# The runner deletes the admin row before every live suite, so this copy has
# no admin. Bootstrap the known account from the environment.
con = sqlite3.connect(os.path.join(APP, "instance", "zefira.db"))
con.execute("delete from admins")
con.commit()
con.close()

proc = subprocess.Popen(
    [PY, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port",
     str(PORT), "--no-server-header", "--no-proxy-headers"],
    cwd=APP, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    env=dict(os.environ, ZEFIRA_ADMIN_USERNAME="admin",
             ZEFIRA_ADMIN_PASSWORD=PW))
try:
    for _ in range(280):
        time.sleep(0.25)
        try:
            urllib.request.urlopen(BASE + "/login", timeout=2).read()
            break
        except urllib.error.HTTPError:
            break
        except Exception:
            continue
    CH = login()

    # ---- fixtures ---------------------------------------------------------
    st, node = call("POST", "/api/server-nodes",
                    {"name": "inode_" + SUF, "address": "127.0.0.1",
                     "check_port": 443, "note": ""}, CH)
    check("fixture: server node created", st == 200, st)
    node_id = node.get("id") if isinstance(node, dict) else None

    g1_name = "iga_" + SUF
    g2_name = "igb_" + SUF
    extra_name = "igx_" + SUF
    st, g1 = call("POST", "/api/groups", {
        "name": g1_name, "note": "alpha note",
        "default_protocols": ["vless", "vmess"],
        "allowed_protocols": ["vless"],
        "default_volume_gb": 12.5, "default_days": 40,
        "default_device_limit": 3,
        "allowed_node_ids": [node_id] if node_id else [],
        "quota_period": "weekly", "quota_period_volume_gb": 7.5}, CH)
    check("fixture: group alpha created", st == 200 and g1.get("id"), st)
    st, g2 = call("POST", "/api/groups", {
        "name": g2_name, "note": "beta note",
        "default_protocols": ["trojan"],
        "default_volume_gb": 9, "default_days": 20,
        "quota_period": "monthly", "quota_period_volume_gb": 3}, CH)
    check("fixture: group beta created", st == 200 and g2.get("id"), st)

    reseller_name = "res_" + SUF
    st, reseller = call("POST", "/api/admins", {
        "username": reseller_name, "password": "ResPass2026x",
        "role": "reseller"}, CH)
    check("fixture: reseller created", st == 200 and reseller.get("id"), st)
    # A separate opener so the owner session stays logged in as the owner.
    RES_OPENER = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def res_call(method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        h = {"X-Requested-With": "XMLHttpRequest"}
        if data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(BASE + path, data=data, headers=h,
                                     method=method)
        try:
            with RES_OPENER.open(req, timeout=60) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    st, _ = res_call("POST", "/api/login",
                     {"username": reseller_name, "password": "ResPass2026x"})
    check("fixture: reseller can log in", st == 200, st)

    u1_name = "iu1_" + SUF
    u2_name = "iu2_" + SUF
    st, u1 = res_call("POST", "/api/users", {
        "username": u1_name, "protocols": ["vless"],
        "volume_gb": 100, "days": 300, "group_id": g1["id"]})
    check("fixture: reseller-owned customer created",
          st == 200 and u1.get("owner_admin_id") == reseller["id"]
          and u1.get("group_id") == g1["id"], str(u1)[:160])
    st, u2 = call("POST", "/api/users", {
        "username": u2_name, "protocols": ["trojan"],
        "volume_gb": 50, "days": 100, "group_id": g2["id"],
        "quota_period": "custom", "quota_period_days": 9,
        "quota_period_volume_gb": 2.5}, CH)
    check("fixture: panel customer with a custom quota created",
          st == 200 and u2.get("quota_period") == "custom", str(u2)[:160])

    # Lifetime usage: a positive add_used_gb grows used_gb AND the lifetime
    # accumulator in one call (reset-usage would move the cycle into the
    # accumulator a second time).
    st, _ = call("PATCH", "/api/users/%s" % u2["id"], {"add_used_gb": 4.25}, CH)
    check("fixture: usage added", st == 200, st)

    U_FIELDS = ("owner_admin_id", "group_id", "total_used_gb",
                "quota_period", "quota_period_days", "quota_reset_anchor",
                "quota_last_reset", "quota_period_volume_gb",
                "volume_gb", "used_gb", "is_active")
    G_FIELDS = ("note", "default_protocols", "allowed_protocols",
                "default_volume_gb", "default_days", "default_device_limit",
                "allowed_node_ids", "quota_period", "quota_period_volume_gb")

    def users_now():
        st, out = call("GET", "/api/users", None, CH)
        return {u["username"]: {k: u.get(k) for k in U_FIELDS}
                for u in (out.get("items") or [])}

    def groups_now():
        st, out = call("GET", "/api/groups", None, CH)
        return {g["name"]: {k: g.get(k) for k in G_FIELDS} for g in out}

    BEFORE_U = users_now()
    BEFORE_G = groups_now()
    check("fixture: the quota anchor exists before the backup",
          bool(BEFORE_U[u2_name]["quota_reset_anchor"]),
          str(BEFORE_U[u2_name]))

    # ---- the backup carries the state ------------------------------------
    st, bak = call("POST", "/api/backup", {"password_confirm": PW}, CH)
    check("backup answers 200", st == 200 and isinstance(bak, dict), st)
    check("backup declares the current format version",
          bak.get("version") == 10, bak.get("version"))
    check("backup carries the user_groups section",
          isinstance(bak.get("user_groups"), list)
          and {g.get("name") for g in bak["user_groups"]} >= {g1_name, g2_name},
          str([g.get("name") for g in bak.get("user_groups") or []])[:160])
    b1 = next((g for g in bak["user_groups"] if g.get("name") == g1_name), {})
    check("group backup carries its policy and quota template",
          b1.get("default_protocols") == ["vless", "vmess"]
          and b1.get("allowed_protocols") == ["vless"]
          and b1.get("allowed_node_names") == ["inode_" + SUF]
          and b1.get("quota_period") == "weekly"
          and abs(float(b1.get("quota_period_volume_gb") or 0) - 7.5) < 0.01,
          str(b1)[:180])
    row1 = next((u for u in bak["users"] if u.get("username") == u1_name), {})
    row2 = next((u for u in bak["users"] if u.get("username") == u2_name), {})
    check("customer backup carries ownership, group and quota",
          row1.get("owner_admin_id") == reseller["id"]
          and row1.get("group_id") == g1["id"]
          and row1.get("quota_period") == "weekly"
          and row2.get("total_used_gb") == 4.25
          and row2.get("quota_period") == "custom"
          and row2.get("quota_period_days") == 9,
          str(row1)[:120] + " / " + str(row2)[:120])

    # ---- mutate the destination: an id collision, a changed group --------
    st, _ = call("DELETE", "/api/groups/%s" % g1["id"], None, CH)
    check("destination: alpha group deleted", st == 200, st)
    st, g1_new = call("POST", "/api/groups", {
        "name": g1_name, "note": "destination changed this",
        "default_protocols": ["ss"]}, CH)
    check("destination: alpha recreated under the same name with a new id",
          st == 200 and g1_new.get("id") != g1["id"],
          "%r vs %r" % (g1_new.get("id"), g1["id"]))
    st, _ = call("PATCH", "/api/groups/%s" % g2["id"],
                 {"note": "destination overwrote beta"}, CH)
    check("destination: beta group edited", st == 200, st)
    st, extra = call("POST", "/api/groups", {"name": extra_name,
                                            "note": "not in the backup"}, CH)
    check("destination: unrelated group created",
          st == 200 and extra.get("id"), st)

    SNAP_U = users_now()
    SNAP_G = groups_now()

    # ---- every failure is explicit AND atomic ----------------------------
    def expect_refused(label, payload, needle):
        st, out = restore(payload, CH)
        detail = out.get("detail") if isinstance(out, dict) else str(out)
        check(label + ": refused with 400", st == 400, "%s %s" % (st, detail))
        check(label + ": the reason is explicit",
              needle.lower() in str(detail).lower(), str(detail)[:160])
        check(label + ": users unchanged (transaction rolled back)",
              users_now() == SNAP_U)
        check(label + ": groups unchanged (transaction rolled back)",
              groups_now() == SNAP_G)

    future = json.loads(json.dumps(bak))
    future["version"] = 999
    expect_refused("a future backup version", future, "format version")

    dup = json.loads(json.dumps(bak))
    dup["user_groups"] = [dict(dup["user_groups"][0]),
                          dict(dup["user_groups"][0], id=999999)]
    expect_refused("duplicate group names", dup, "duplicate group name")

    no_group = json.loads(json.dumps(bak))
    no_group["user_groups"] = []
    expect_refused("a user referencing a missing group", no_group,
                   "cannot resolve group_id")

    no_admin = json.loads(json.dumps(bak))
    no_admin["admins"] = []
    expect_refused("a user whose owner is not identified", no_admin,
                   "cannot resolve owner_admin_id")

    ghost = json.loads(json.dumps(bak))
    ghost["admins"] = [
        (dict(a, username="ghost_" + SUF)
         if a.get("id") == reseller["id"] else a)
        for a in ghost["admins"]]
    expect_refused("a user owned by a reseller that does not exist", ghost,
                   "no admin with that username")

    # ---- the real round trip ---------------------------------------------
    st, out = restore(bak, CH)
    check("round trip: restore answers 200", st == 200, st)
    check("round trip: both groups restored",
          ((out or {}).get("restored_groups") or 0) >= 2, str(out)[:160])
    check("round trip: no customer was skipped", (out or {}).get("skipped") == 0,
          str(out)[:160])
    CH = login()

    AFTER_U = users_now()
    AFTER_G = groups_now()
    # group_id is checked separately: the destination group was recreated, so
    # the restored id is EXPECTED to differ from the pre-backup one.
    NO_GID = tuple(k for k in U_FIELDS if k != "group_id")
    for name in (u1_name, u2_name):
        check("round trip: %s survives with every field" % name,
              {k: AFTER_U.get(name, {}).get(k) for k in NO_GID}
              == {k: BEFORE_U.get(name, {}).get(k) for k in NO_GID},
              "before=%r after=%r" % (BEFORE_U.get(name), AFTER_U.get(name)))
    check("round trip: the owner id points at the same reseller",
          AFTER_U[u1_name]["owner_admin_id"] == reseller["id"],
          AFTER_U[u1_name]["owner_admin_id"])
    check("round trip: the group reference follows the NAME, not the old id",
          AFTER_U[u1_name]["group_id"] == g1_new["id"]
          and AFTER_U[u1_name]["group_id"] != g1["id"],
          "restored=%r recreated=%r original=%r"
          % (AFTER_U[u1_name]["group_id"], g1_new["id"], g1["id"]))
    check("round trip: an unchanged group keeps its own id",
          AFTER_U[u2_name]["group_id"] == BEFORE_U[u2_name]["group_id"],
          "%r vs %r" % (AFTER_U[u2_name]["group_id"],
                        BEFORE_U[u2_name]["group_id"]))
    check("round trip: lifetime usage survives",
          AFTER_U[u2_name]["total_used_gb"] == 4.25,
          AFTER_U[u2_name]["total_used_gb"])
    for name in (g1_name, g2_name):
        check("round trip: group %s is restored byte-for-byte" % name,
              AFTER_G.get(name) == BEFORE_G.get(name),
              "before=%r after=%r" % (BEFORE_G.get(name), AFTER_G.get(name)))
    check("round trip: the unrelated group was not overwritten",
          extra_name in AFTER_G and AFTER_G[extra_name]["note"] == "not in the backup",
          str(AFTER_G.get(extra_name)))

    # ---- a legacy (v9) backup still restores -----------------------------
    legacy_name = "ileg_" + SUF
    legacy = {
        "zefira_backup": True, "password_confirm": PW, "version": 9,
        "users": [{
            "username": legacy_name, "protocol": "vless",
            "protocols": "vless", "note": "", "volume_gb": 5, "used_gb": 0,
            "token": uuid.uuid4().hex, "secret_data": "{}",
            "is_active": True, "device_limit": None,
            "start_on_first_use": False, "duration_days": 30,
            "expires_at": "2031-01-01T00:00:00"}],
        "admins": [], "settings": {}, "templates": [],
    }
    st, out = restore(legacy, CH)
    check("legacy v9 backup: still accepted", st == 200, "%s %s" % (st, out))
    CH = login()
    st, found = call("GET", "/api/users?q=" + legacy_name, None, CH)
    hit = next((u for u in (found.get("items") or [])
                if u["username"] == legacy_name), None)
    check("legacy v9 backup: the customer is restored with defaults",
          hit is not None and hit.get("owner_admin_id") is None
          and hit.get("group_id") is None
          and (hit.get("quota_period") or "") == "",
          str(hit)[:160])
finally:
    proc.terminate()
    try:
        proc.wait(timeout=25)
    except Exception:
        proc.kill()
    shutil.rmtree(WORK, ignore_errors=True)

n = sum(1 for _k, v in ok if v)
print()
print("=== %d/%d ===" % (n, len(ok)))
sys.exit(0 if n == len(ok) else 1)
