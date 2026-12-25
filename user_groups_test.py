"""
TASK 001-D: user groups acceptance suite (live panel).

Covers: group CRUD, defaults filling create blanks, allowed_protocols
constraint, assignment/move/unassign, group filter, per-group counters,
SAFE delete (customers kept, ungrouped), pre-existing ungrouped users, and
reseller read-only group access.
Run:  user_groups_test.py http://127.0.0.1:8011 admin PASS
"""
import json
import sys
import urllib.error
import urllib.request
import uuid

import test_isolation  # noqa: E402
BASE = test_isolation.live_base()
ADMIN = sys.argv[2] if len(sys.argv) > 2 else "admin"
PASSWORD = sys.argv[3] if len(sys.argv) > 3 else "YOUR_PASSWORD"

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    mark = "\033[92mPASS\033[0m" if cond else "\033[91mFAIL\033[0m"
    print(f"[{mark}] {name}" + (f"  ({detail})" if detail and not cond else ""))


def req(method, path, body=None, headers=None, timeout=30):
    h = {"User-Agent": "zefira-groups/1.0"}
    if method not in ("GET", "HEAD", "OPTIONS"):
        h["X-Requested-With"] = "XMLHttpRequest"
    if headers:
        h.update(headers)
    data = body.encode() if isinstance(body, str) else body
    if body is not None:
        h.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        resp = urllib.request.urlopen(r, timeout=timeout)
        return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except Exception as e:
        return 0, {}, str(e).encode()


def login(username, password):
    st, hd, _ = req("POST", "/api/login", json.dumps(
        {"username": username, "password": password}),
        {"X-Requested-With": "XMLHttpRequest"})
    tok = ""
    for part in ((hd.get("set-cookie") or hd.get("Set-Cookie") or "")).split(";"):
        if part.strip().startswith("zefira_session="):
            tok = part.split("=", 1)[1]
    return st, ({"Cookie": f"zefira_session={tok}",
                 "X-Requested-With": "XMLHttpRequest"} if tok else {})


print(f"=== USER GROUPS SUITE -> {BASE} ===")
st, OWNER = login(ADMIN, PASSWORD)
check("owner login", st == 200, f"{st}")
if st != 200:
    sys.exit(2)

# ---- group CRUD -------------------------------------------------------------
GNAME = "grp_" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/groups", json.dumps({
    "name": GNAME,
    "note": "suite group",
    "default_protocols": ["vless", "reality"],
    "allowed_protocols": ["vless", "reality", "vmess"],
    "default_volume_gb": 20,
    "default_days": 30,
    "default_device_limit": 2,
}), OWNER)
g = json.loads(b) if st == 200 else {}
check("create group", st == 200 and g.get("name") == GNAME, f"{st} {b[:120]!r}")
check("defaults stored",
      g.get("default_protocols") == ["vless", "reality"]
      and g.get("default_volume_gb") == 20 and g.get("default_days") == 30
      and g.get("default_device_limit") == 2, str(g))
st, _, _ = req("POST", "/api/groups", json.dumps({"name": GNAME}), OWNER)
check("duplicate group name -> 409", st == 409, f"{st}")
st, _, _ = req("POST", "/api/groups", json.dumps(
    {"name": "gr", "default_volume_gb": 0.01}), OWNER)
check("name below 3 chars -> 422", st == 422, f"{st}")

st, _, b = req("PATCH", f"/api/groups/{g.get('id')}", json.dumps({
    "note": "edited",
}), OWNER)
gp = json.loads(b) if st == 200 else {}
check("edit group", st == 200 and gp.get("note") == "edited", f"{st} {gp}")
st, _, _ = req("PATCH", f"/api/groups/{g.get('id')}", json.dumps({}), OWNER)
check("no-op patch -> 422", st == 422, f"{st}")
st, _, _ = req("PATCH", "/api/groups/999999", json.dumps({"note": "x"}), OWNER)
check("patch missing group -> 404", st == 404, f"{st}")

# ---- create-in-group: defaults fill blanks, allowed constrains ---------------
U1 = "gu" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": U1, "group_id": g.get("id"),
}), OWNER)
u1 = json.loads(b) if st == 200 else {}
check("create with group alone uses ALL defaults", st == 200
      and set(u1.get("protocols") or []) == {"vless", "reality"}
      and u1.get("volume_gb") == 20 and u1.get("device_limit") == 2
      and u1.get("group_id") == g.get("id"), f"{st} {u1}")
check("default_days applied (expiry ~30d out)",
      u1.get("expires_at") and u1["expires_at"] > "2027-01-01", str(u1.get("expires_at")))

U2 = "go" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": U2, "group_id": g.get("id"),
    "protocols": ["vmess"], "volume_gb": 5,
}), OWNER)
check("explicit fields override defaults (allowed protocol)", st == 200
      and (json.loads(b) if st == 200 else {}).get("protocols") == ["vmess"]
      and (json.loads(b) if st == 200 else {}).get("volume_gb") == 5, f"{st} {b[:120]!r}")

st, _, _ = req("POST", "/api/users", json.dumps({
    "username": "gb" + uuid.uuid4().hex[:8], "group_id": g.get("id"),
    "protocols": ["hysteria2"],
}), OWNER)
check("protocol outside allowed -> 422", st == 422, f"{st}")

st, _, _ = req("POST", "/api/users", json.dumps({
    "username": "gn" + uuid.uuid4().hex[:8], "group_id": 999999,
    "protocols": ["vless"], "volume_gb": 5, "days": 30,
}), OWNER)
check("create with missing group -> 404", st == 404, f"{st}")

# ---- assignment / move / unassign -------------------------------------------
st, _, b = req("PATCH", f"/api/users/{u1.get('id')}",
               json.dumps({"group_id": None}), OWNER)
check("clear_group flag needed (bare null not accepted)", st == 422, f"{st}")
# create a second group and MOVE u1 into it
G2NAME = "grp2_" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/groups", json.dumps({"name": G2NAME}), OWNER)
g2 = json.loads(b) if st == 200 else {}
st, _, b = req("PATCH", f"/api/users/{u1.get('id')}",
               json.dumps({"group_id": g2.get("id")}), OWNER)
check("move user to another group", st == 200
      and (json.loads(b) if st == 200 else {}).get("group_id") == g2.get("id"),
      f"{st} {b[:120]!r}")
st, _, b = req("PATCH", f"/api/users/{u1.get('id')}",
               json.dumps({"clear_group": True}), OWNER)
check("clear_group unassigns", st == 200
      and (json.loads(b) if st == 200 else {}).get("group_id") is None,
      f"{st} {b[:120]!r}")
st, _, _ = req("PATCH", f"/api/users/{u1.get('id')}",
               json.dumps({"group_id": 999999}), OWNER)
check("assign to missing group -> 404", st == 404, f"{st}")

# ---- filter + counters -------------------------------------------------------
st, _, b = req("GET", f"/api/users?group_id={g.get('id')}", headers=OWNER)
try:
    fl = json.loads(b)
except Exception:
    fl = {}
check("group filter returns only that group's users", st == 200
      and all((it.get("group_id") == g.get("id")) for it in fl.get("items", []))
      and any(it.get("username") == U2 for it in fl.get("items", [])), f"{st}")
st, _, b = req("GET", "/api/users?group_id=0", headers=OWNER)
try:
    un = json.loads(b)
except Exception:
    un = {}
check("ungrouped filter returns no group users", st == 200
      and all(it.get("group_id") is None for it in un.get("items", []))
      and any(it.get("username") == U1 for it in un.get("items", [])), f"{st}")

st, _, b = req("GET", "/api/groups", headers=OWNER)
try:
    glist = {x["name"]: x for x in json.loads(b)}
except Exception:
    glist = {}
check("group counters: total+active", st == 200
      and glist.get(GNAME, {}).get("total_users") >= 1
      and glist.get(GNAME, {}).get("active_users") >= 1
      and glist.get(GNAME, {}).get("volume_gb", 0) >= 5, f"{glist.get(GNAME)}")

# ---- policy edit does NOT rewrite existing users -----------------------------
st, _, _ = req("PATCH", f"/api/groups/{g.get('id')}",
               json.dumps({"default_volume_gb": 99}), OWNER)
st, _, b = req("GET", f"/api/users?group_id={g.get('id')}", headers=OWNER)
try:
    after = json.loads(b)
except Exception:
    after = {}
vols = [it.get("volume_gb") for it in after.get("items", [])
        if it.get("username") == U2]
check("policy change never rewrites existing members", st == 200
      and vols == [5], f"{vols}")
# the edited default applies only to FUTURE creates
st, _, b = req("POST", "/api/users", json.dumps({
    "username": "gn" + uuid.uuid4().hex[:8], "group_id": g.get("id"),
}), OWNER)
check("edited default applies to future creates", st == 200
      and (json.loads(b) if st == 200 else {}).get("volume_gb") == 99, f"{st}")

# ---- reseller: read-only groups ----------------------------------------------
RNAME = "gres_" + uuid.uuid4().hex[:6]
st, _, b = req("POST", "/api/admins", json.dumps({
    "username": RNAME, "password": "GrpTest2026x", "role": "reseller",
    "max_users": 50, "max_total_volume_gb": 100,
}), OWNER)
r = json.loads(b) if st == 200 else {}
st, R = login(RNAME, "GrpTest2026x")
check("reseller logs in", st == 200, f"{st}")
st, _, _ = req("GET", "/api/groups", headers=R)
check("reseller CAN list groups (200)", st == 200, f"{st}")
st, _, _ = req("POST", "/api/groups", json.dumps({"name": "g" + uuid.uuid4().hex[:6]}), R)
check("reseller CANNOT create groups (403)", st == 403, f"{st}")
st, _, _ = req("DELETE", f"/api/groups/{g.get('id')}", headers=R)
check("reseller CANNOT delete groups (403)", st == 403, f"{st}")
RGU = "gr" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": RGU, "group_id": g.get("id"),
}), R)
check("reseller creates customer into a group (defaults applied)", st == 200
      and set((json.loads(b) if st == 200 else {}).get("protocols") or [])
      == {"vless", "reality"}, f"{st} {b[:140]!r}")

# ---- SAFE delete -------------------------------------------------------------
st, _, b = req("DELETE", f"/api/groups/{g.get('id')}", headers=OWNER)
del_out = json.loads(b) if st == 200 else {}
check("delete group", st == 200 and del_out.get("ungrouped_users", 0) >= 2,
      f"{st} {del_out}")
st, _, _ = req("DELETE", f"/api/groups/{g.get('id')}", headers=OWNER)
check("double delete -> 404", st == 404, f"{st}")
st, _, b = req("GET", f"/api/users?group_id=0", headers=OWNER)
try:
    after_del = json.loads(b)
except Exception:
    after_del = {}
names = [it.get("username") for it in after_del.get("items", [])]
check("deleted group's customers KEPT (now ungrouped)",
      U2 in names and RGU in names, f"U2 in list: {U2 in names}, RGU: {RGU in names}")
st, _, _ = req("GET", "/api/users", headers=OWNER)
try:
    allu = json.loads(b)
except Exception:
    allu = {}
kept = [it for it in allu.get("items", []) if it.get("username") in (U1, U2, RGU)]
check("customers still active after group deletion", st == 200
      and len(kept) == 3 and all(it.get("is_active") for it in kept), f"{len(kept)}")

# ---- ungrouped pre-existing users untouched -----------------------------------
st, _, b = req("GET", "/api/users?group_id=0", headers=OWNER)
try:
    un2 = json.loads(b)
except Exception:
    un2 = {}
check("old ungrouped users unaffected", st == 200
      and all(it.get("group_id") is None for it in un2.get("items", [])), f"{st}")

# ---- cleanup ------------------------------------------------------------------
try:
    for a in (r, g2):
        if a.get("id"):
            req("PATCH", f"/api/admins/{a['id']}", json.dumps({"is_active": False}), OWNER)
except Exception:
    pass

passed = sum(1 for _, ok, _ in results if ok)
failed = sum(1 for _, ok, _ in results if not ok)
print(f"\n=== {passed}/{len(results)} passed ===")
for name, ok, detail in results:
    if not ok:
        print(f"  FAILED: {name}  ({detail})")
sys.exit(1 if failed else 0)
