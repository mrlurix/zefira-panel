# -*- coding: utf-8 -*-
"""TASK 001-E: bulk user operations acceptance suite (live panel)."""
import json
import sys
import urllib.error
import urllib.request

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
    h = {"User-Agent": "zefira-bulk/1.0"}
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


def mkuser():
    name = "bu" + __import__("uuid").uuid4().hex[:8]
    st, _, b = req("POST", "/api/users", json.dumps(
        {"username": name, "protocols": ["vless"], "volume_gb": 10, "days": 30}), OWNER)
    return (json.loads(b) if st == 200 else {}), name


print(f"=== BULK OPS SUITE -> {BASE} ===")
st, OWNER = login(ADMIN, PASSWORD)
check("owner login", st == 200, f"{st}")
if st != 200:
    sys.exit(2)

u1, n1 = mkuser(); u2, n2 = mkuser(); u3, n3 = mkuser()
check("3 fixture users created", all(u.get("id") for u in (u1, u2, u3)),
      f"{bool(u1.get('id'))},{bool(u2.get('id'))},{bool(u3.get('id'))}")
ids = [u1["id"], u2["id"], u3["id"]]

# pause u2 first so enable has work to do
st, _, _ = req("PATCH", f"/api/users/{u2['id']}", json.dumps({"is_active": False}), OWNER)

# ---- enable/disable ----------------------------------------------------------
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "enable", "user_ids": ids}), OWNER)
out = json.loads(b) if st == 200 else {}
check("bulk enable all 3", st == 200 and out.get("ok") == 3
      and out.get("skipped") == 0, f"{st} {out}")
check("per-user results shape", all(r.get("status") == "ok" for r in out.get("results", [])), "")
st, _, b = req("GET", "/api/users?q=" + n2, headers=OWNER)
check("disabled user re-enabled in DB", st == 200
      and (json.loads(b).get("items") or [{}])[0].get("is_active") is True, f"{st}")

st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "disable", "user_ids": ids}), OWNER)
out = json.loads(b) if st == 200 else {}
check("bulk disable all 3", st == 200 and out.get("ok") == 3, f"{st} {out}")
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "enable", "user_ids": ids}), OWNER)

# ---- extend / volume ----------------------------------------------------------
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "extend_days", "user_ids": ids, "extend_days": 10}), OWNER)
out = json.loads(b) if st == 200 else {}
check("bulk extend +10d", st == 200 and out.get("ok") == 3, f"{st}")
check("extend result carries the change label",
      all(r.get("change") == "+10d" for r in out.get("results", [])), "")
st, _, b = req("GET", f"/api/users/{u1['id']}", headers=OWNER)
after_extend = json.loads(b) if st == 200 else {}
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "add_volume_gb", "user_ids": ids, "add_volume_gb": 5}), OWNER)
out = json.loads(b) if st == 200 else {}
check("bulk volume +5GB", st == 200 and out.get("ok") == 3, f"{st}")

# ---- set_group / clear_group ---------------------------------------------------
st, _, b = req("POST", "/api/groups", json.dumps({"name": "blk_" + __import__("uuid").uuid4().hex[:8]}), OWNER)
grp = json.loads(b) if st == 200 else {}
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "set_group", "user_ids": ids, "set_group_id": grp.get("id")}), OWNER)
out = json.loads(b) if st == 200 else {}
check("bulk set_group", st == 200 and out.get("ok") == 3, f"{st}")
st, _, b = req("GET", f"/api/users?group_id={grp.get('id')}", headers=OWNER)
check("all 3 users are now in the group",
      (json.loads(b).get("total") if st == 200 else 0) == 3, f"{st}")
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "clear_group", "user_ids": ids}), OWNER)
out = json.loads(b) if st == 200 else {}
check("bulk clear_group", st == 200 and out.get("ok") == 3, f"{st}")
st, _, b = req("GET", f"/api/users?group_id=0", headers=OWNER)
ungrouped = json.loads(b) if st == 200 else {}
check("all 3 ungrouped after clear", st == 200
      and all(any(it["id"] == i for it in ungrouped.get("items", [])) for i in ids), f"{st}")

# ---- idempotency / no double-apply on duplicates --------------------------------
def _user_volume(uid, name):
    st, _, b = req("GET", "/api/users?q=" + name, headers=OWNER)
    items = json.loads(b).get("items", []) if st == 200 else []
    return next((it.get("volume_gb") for it in items if it.get("id") == uid), None)

before = _user_volume(u1["id"], n1)
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "add_volume_gb", "user_ids": [u1["id"], u1["id"], u1["id"]],
     "add_volume_gb": 2}), OWNER)
out = json.loads(b) if st == 200 else {}
check("duplicate ids deduplicated (one row per id)", st == 200
      and len(out.get("results", [])) == 1, f"{out}")
after = _user_volume(u1["id"], n1)
check("volume delta applied EXACTLY once (+2 not +6)",
      before is not None and after is not None
      and abs(after - (before + 2)) < 1e-6,
      f"before={before} after={after}")

# ---- validation / audit ---------------------------------------------------------
st, _, _ = req("POST", "/api/users/bulk", json.dumps(
    {"op": "extend_days", "user_ids": ids}), OWNER)
check("op without its payload -> 422", st == 422, f"{st}")
st, _, _ = req("POST", "/api/users/bulk", json.dumps(
    {"op": "set_group", "user_ids": ids, "set_group_id": 999999}), OWNER)
check("set_group to missing group -> 404 for every row (batch reports it)", st == 200, f"{st}")
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "set_group", "user_ids": ids, "set_group_id": 999999}), OWNER)
out = json.loads(b) if st == 200 else {}
check("missing-group rows are 'failed', nothing applied", st == 200
      and out.get("ok") == 0 and all(rr.get("status") == "failed"
                                     for rr in out.get("results", [])), f"{out}")
st, _, _ = req("POST", "/api/users/bulk", json.dumps(
    {"op": "enable", "user_ids": []}), OWNER)
check("empty id list -> 422", st == 422, f"{st}")
st, _, _ = req("POST", "/api/users/bulk", json.dumps(
    {"op": "enable", "user_ids": ids}), {})
check("unauthenticated bulk -> 401", st == 401, f"{st}")

# mixed results: one missing id
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "enable", "user_ids": ids + [999999]}), OWNER)
out = json.loads(b) if st == 200 else {}
check("missing id reported per-row, others ok", st == 200
      and out.get("ok") == 3 and out.get("skipped") == 1
      and any(r.get("status") == "not_found" for r in out.get("results", [])), f"{out}")

st, _, b = req("GET", "/api/audit", headers=OWNER)
check("BULK_OP audited", "BULK_OP" in b.decode("utf-8", "replace"), "")

# ---- reseller scoping -----------------------------------------------------------
st, _, b = req("POST", "/api/admins", json.dumps(
    {"username": "bres_" + __import__("uuid").uuid4().hex[:6],
     "password": "BlkTest2026x", "role": "reseller"}), OWNER)
r = json.loads(b) if st == 200 else {}
st, R = login(r.get("username"), "BlkTest2026x")
check("reseller logs in", st == 200, f"{st}")
st, _, b = req("POST", "/api/users/bulk", json.dumps(
    {"op": "enable", "user_ids": ids}), R)
check("reseller CANNOT use bulk endpoint (403)", st == 403, f"{st}")
st, _, b = req("POST", "/api/users", json.dumps(
    {"username": "bro" + __import__("uuid").uuid4().hex[:8], "protocols": ["vless"],
     "volume_gb": 5, "days": 30}), R)
own_user = json.loads(b) if st == 200 else {}
own_id = own_user.get("id")
check("reseller still creates its own user (per-user path works)", st == 200, f"{st}")

# ---- cleanup ---------------------------------------------------------------------
for uid in ids:
    req("DELETE", f"/api/users/{uid}", headers=OWNER)
if own_id:
    req("DELETE", f"/api/users/{own_id}", headers=R)
if grp.get("id"):
    req("DELETE", f"/api/groups/{grp['id']}", headers=OWNER)
if r.get("id"):
    req("PATCH", f"/api/admins/{r['id']}", json.dumps({"is_active": False}), OWNER)

passed = sum(1 for _, ok, _ in results if ok)
failed = sum(1 for _, ok, _ in results if not ok)
print(f"\n=== {passed}/{len(results)} passed ===")
for name, ok, detail in results:
    if not ok:
        print(f"  FAILED: {name}  ({detail})")
sys.exit(1 if failed else 0)
