# -*- coding: utf-8 -*-
"""
TASK 001-F: periodic quota acceptance suite.

TASK 003-G isolation: with no live target this suite starts its OWN panel
from a guarded temporary workspace (fresh, empty database; every fixture
user/group is created by the test through the API) and every direct DB
touch - the anchor backdating and the concurrent-roll invariant read -
goes to that workspace's database. With an explicit live target (the
run_all_tests.py contract) it tests that panel, but the direct-DB path
is still decided by the central guard BEFORE the first login: in a real
checkout the suite refuses (exit 2) instead of ever opening
instance/zefira.db for writing; on a disposable copy under the temp
directory the copy's own instance database is allowed, exactly as in
attack_test.py. ZEFIRA_TEST_DB_PATH may name the live panel's database
explicitly; it is guard-validated the same way and there is never a
fallback to the real instance.
Run (isolated):  periodic_quota_test.py
Run (live):       periodic_quota_test.py http://127.0.0.1:8011 admin PASS
"""
import atexit
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta

import test_isolation  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))

_PANEL_PROC = None
WS = None


def _stop_panel():
    global _PANEL_PROC, WS
    if _PANEL_PROC is not None:
        try:
            _PANEL_PROC.terminate()
            _PANEL_PROC.wait(timeout=20)
        except Exception:
            try:
                _PANEL_PROC.kill()
                _PANEL_PROC.wait(timeout=10)
            except Exception:
                pass
        _PANEL_PROC = None
    if WS:
        # The panel may still hold its WAL/SHM files for a moment on
        # Windows; retry briefly instead of leaving the workspace behind.
        for _ in range(12):
            try:
                shutil.rmtree(WS)
                break
            except OSError:
                time.sleep(0.5)
        WS = None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _refuse(msg):
    print("[REFUSED] %s" % msg)
    _stop_panel()
    sys.exit(2)


# The direct-DB path is decided NOW, before the first login or any other
# mutation, and validated by the one central guard. check_test_database
# canonicalises first, so the direct, relative, canonical-equivalent and
# junction/symlink forms of the real database are all refused here in a
# real checkout - before a single byte is written anywhere.
_requested_db = os.environ.get("ZEFIRA_TEST_DB_PATH", "").strip()
try:
    _validated_db = (test_isolation.check_test_database(_requested_db,
                                                        "test database")
                     if _requested_db else None)
except test_isolation.RealInstanceAccessError as exc:
    _refuse(str(exc))

_live_target = ((sys.argv[1] if len(sys.argv) > 1 else "")
                or os.environ.get("ZEFIRA_LIVE_TARGET", "")).strip()
if _live_target:
    BASE = test_isolation.live_base()
    ADMIN = sys.argv[2] if len(sys.argv) > 2 else "admin"
    PASSWORD = sys.argv[3] if len(sys.argv) > 3 else "YOUR_PASSWORD"
    try:
        TEST_DB_PATH = _validated_db or test_isolation.check_test_database(
            os.path.join(ROOT, "instance", "zefira.db"), "test database")
    except test_isolation.RealInstanceAccessError as exc:
        _refuse(str(exc))
else:
    # Isolated mode: our own panel, our own empty database, in a temp
    # workspace. The subprocess runs with cwd=WS and a controlled env
    # (subprocess_env drops any inherited DATABASE_URL), so no path to
    # the real instance/ can reach it.
    try:
        WS, _panel_instance = test_isolation.panel_workspace(
            "zefira_pquota_")
    except test_isolation.RealInstanceAccessError as exc:
        _refuse(str(exc))
    atexit.register(_stop_panel)
    _own_db = os.path.join(_panel_instance, "zefira.db")
    if _validated_db and _validated_db != test_isolation.check_test_database(
            _own_db, "panel test database"):
        _refuse("ZEFIRA_TEST_DB_PATH is only honored with an explicit live "
                "target; the isolated panel owns %s" % _own_db)
    TEST_DB_PATH = test_isolation.check_test_database(
        _own_db, "panel test database")
    ADMIN = "admin"
    PASSWORD = "QuotaIsolated2026"
    BASE = "http://127.0.0.1:%d" % _free_port()
    _PANEL_PROC = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
         "--port", BASE.rsplit(":", 1)[1], "--no-server-header",
         "--no-proxy-headers"],
        cwd=WS,
        env=test_isolation.subprocess_env(
            ZEFIRA_ADMIN_USERNAME=ADMIN, ZEFIRA_ADMIN_PASSWORD=PASSWORD,
            PYTHONUNBUFFERED="1"),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _up = False
    for _ in range(240):
        if _PANEL_PROC.poll() is not None:
            break
        time.sleep(0.25)
        try:
            urllib.request.urlopen(BASE + "/login", timeout=2).read()
            _up = True
            break
        except urllib.error.HTTPError:
            _up = True
            break
        except Exception:
            continue
    if not _up:
        _refuse("the isolated panel did not start in its temp workspace")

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
    h = {"User-Agent": "zefira-quota2/1.0"}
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


def db():
    # TEST_DB_PATH was guard-validated above, before the first login.
    return sqlite3.connect(TEST_DB_PATH)


print(f"=== PERIODIC QUOTA SUITE -> {BASE} ===")
st, OWNER = login(ADMIN, PASSWORD)
check("owner login", st == 200, f"{st}")
if st != 200:
    sys.exit(2)


def mkuser():
    name = "pq" + uuid.uuid4().hex[:8]
    st, _, b = req("POST", "/api/users", json.dumps(
        {"username": name, "protocols": ["vless"], "volume_gb": 100, "days": 300}), OWNER)
    return (json.loads(b) if st == 200 else {}), name


u1, n1 = mkuser()
check("fixture user created", bool(u1.get("id")), f"{u1.get('id')}")

# ---- validation -------------------------------------------------------------
st, _, _ = req("POST", "/api/users", json.dumps({
    "username": "pqx" + uuid.uuid4().hex[:8], "protocols": ["vless"],
    "volume_gb": 5, "days": 30, "quota_period": "custom",
}), OWNER)
check("custom without days -> 422", st == 422, f"{st}")
st, _, _ = req("POST", "/api/users", json.dumps({
    "username": "pqx" + uuid.uuid4().hex[:8], "protocols": ["vless"],
    "volume_gb": 5, "days": 30, "quota_period": "daily",
}), OWNER)
check("period without volume -> 422", st == 422, f"{st}")

# ---- create with periodic quota ----------------------------------------------
UQ = "pqq" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": UQ, "protocols": ["vless"], "volume_gb": 100, "days": 300,
    "quota_period": "daily", "quota_period_volume_gb": 2,
}), OWNER)
uq = json.loads(b) if st == 200 else {}
check("create with daily periodic quota", st == 200
      and uq.get("quota_period") == "daily"
      and uq.get("quota_period_volume_gb") == 2
      and uq.get("quota_reset_anchor"), f"{st} {uq.get('quota_period')}")

# ---- patch: set / clear -------------------------------------------------------
st, _, b = req("PATCH", f"/api/users/{u1['id']}", json.dumps({
    "set_quota_period": "weekly", "set_quota_period_volume_gb": 10,
}), OWNER)
p1 = json.loads(b) if st == 200 else {}
check("set weekly periodic quota", st == 200
      and p1.get("quota_period") == "weekly"
      and p1.get("quota_period_volume_gb") == 10
      and p1.get("quota_reset_anchor"), f"{st}")
st, _, _ = req("PATCH", f"/api/users/{u1['id']}", json.dumps({
    "set_quota_period": "custom", "set_quota_period_volume_gb": 5,
}), OWNER)
check("custom without days on PATCH -> 422", st == 422, f"{st}")
st, _, b = req("PATCH", f"/api/users/{u1['id']}", json.dumps({
    "set_quota_period": "custom", "set_quota_period_days": 3,
    "set_quota_period_volume_gb": 5,
}), OWNER)
p1 = json.loads(b) if st == 200 else {}
check("custom with days accepted", st == 200
      and p1.get("quota_period") == "custom"
      and p1.get("quota_period_days") == 3, f"{st}")
st, _, b = req("PATCH", f"/api/users/{u1['id']}", json.dumps({
    "set_quota_period": "none",
}), OWNER)
p1 = json.loads(b) if st == 200 else {}
check("clear periodic quota", st == 200
      and p1.get("quota_period") == "" and p1.get("quota_reset_anchor") is None, f"{st}")

# ---- usage & lifetime accounting ---------------------------------------------
# add +3 used twice -> used 6, lifetime 6
st, _, _ = req("PATCH", f"/api/users/{u1['id']}",
               json.dumps({"add_used_gb": 3}), OWNER)
st, _, _ = req("PATCH", f"/api/users/{u1['id']}",
               json.dumps({"add_used_gb": 3}), OWNER)
st, _, b = req("GET", "/api/users?q=" + n1, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0] if st == 200 else {}
check("used accumulated 6", abs((it.get("used_gb") or 0) - 6) < 1e-6, str(it.get("used_gb")))
check("lifetime accumulated 6", abs((it.get("total_used_gb") or 0) - 6) < 1e-6,
      str(it.get("total_used_gb")))
# reset-usage moves 6 into lifetime (now 12), used 0
st, _, _ = req("POST", f"/api/users/{u1['id']}/reset-usage", json.dumps({}), OWNER)
st, _, b = req("GET", "/api/users?q=" + n1, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0] if st == 200 else {}
check("reset-usage keeps lifetime (12) and zeroes used",
      abs((it.get("used_gb") or 0)) < 1e-6
      and abs((it.get("total_used_gb") or 0) - 12) < 1e-6,
      f"used={it.get('used_gb')} lifetime={it.get('total_used_gb')}")
# absolute set DOWN does not add lifetime; set UP adds the diff once
# (12 after reset; +1 for 0->1, +3 for 1->4 => 16)
st, _, _ = req("PATCH", f"/api/users/{u1['id']}", json.dumps({"used_gb": 1}), OWNER)
st, _, _ = req("PATCH", f"/api/users/{u1['id']}", json.dumps({"used_gb": 4}), OWNER)
st, _, b = req("GET", "/api/users?q=" + n1, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0] if st == 200 else {}
check("absolute up adds diff once (lifetime 16)",
      abs((it.get("total_used_gb") or 0) - 16) < 1e-6, str(it.get("total_used_gb")))

# ---- periodic gate: backdate the anchor, fetch, verify reset ------------------
# set weekly/2GB again, then backdate the anchor so the boundary has passed
st, _, _ = req("PATCH", f"/api/users/{u1['id']}", json.dumps({
    "set_quota_period": "weekly", "set_quota_period_volume_gb": 2,
}), OWNER)
con = db()
old_anchor = (utcnow_now := datetime.utcnow()) - timedelta(days=8)
con.execute("UPDATE vpn_users SET quota_reset_anchor=? WHERE username=?",
            (old_anchor.strftime("%Y-%m-%d %H:%M:%S"), ADMIN if False else n1))
con.commit()
con.close()
# used is 4 now > periodic cap 2 → fetch should roll the cycle, reset used 0
st, _, _ = req("GET", "/api/users?q=" + n1, headers=OWNER)
sub_st = req("GET", "/sub/totally-unknown", headers=OWNER)[0]  # warm-up only
st, _, b = req("GET", "/api/users?q=" + n1, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0] if st == 200 else {}
check("stale boundary rolled: used reset to 0",
      abs((it.get("used_gb") or 0)) < 1e-6, str(it.get("used_gb")))
check("lifetime preserved after periodic roll",
      abs((it.get("total_used_gb") or 0) - 20) < 1e-6, str(it.get("total_used_gb")))
check("anchor advanced (next reset in the future)",
      it.get("quota_reset_anchor") and it["quota_reset_anchor"] > datetime.utcnow()
      .strftime("%Y-%m-%dT%H:%M:%S"), str(it.get("quota_reset_anchor")))

# ---- no double reset: fetch twice, used stays 0, lifetime unchanged -----------
st, _, _ = req("GET", "/api/users?q=" + n1, headers=OWNER)
st, _, b = req("GET", "/api/users?q=" + n1, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0] if st == 200 else {}
check("no double reset on repeat fetch",
      abs((it.get("used_gb") or 0)) < 1e-6
      and abs((it.get("total_used_gb") or 0) - 20) < 1e-6,
      f"used={it.get('used_gb')} lifetime={it.get('total_used_gb')}")
# a SET down is a correction: lifetime never shrinks
st, _, _ = req("PATCH", f"/api/users/{u1['id']}", json.dumps({"used_gb": 0.5}), OWNER)
st, _, _ = req("PATCH", f"/api/users/{u1['id']}", json.dumps({"used_gb": 0.1}), OWNER)
st, _, b = req("GET", "/api/users?q=" + n1, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0] if st == 200 else {}
check("absolute down does not add lifetime",
      abs((it.get("total_used_gb") or 0) - 20.5) < 1e-6, str(it.get("total_used_gb")))

# ---- group default periodic quota ---------------------------------------------
st, _, b = req("POST", "/api/groups", json.dumps({
    "name": "pgr_" + uuid.uuid4().hex[:8],
    "quota_period": "monthly", "quota_period_volume_gb": 50,
}), OWNER)
g = json.loads(b) if st == 200 else {}
UG = "pgu" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": UG, "group_id": g.get("id"), "protocols": ["vless"],
    "volume_gb": 100, "days": 300,
}), OWNER)
ug = json.loads(b) if st == 200 else {}
check("group default periodic quota applied at create", st == 200
      and ug.get("quota_period") == "monthly"
      and ug.get("quota_period_volume_gb") == 50, f"{st} {ug.get('quota_period')}")
# ...and explicit fields still win
UG2 = "pgv" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": UG2, "group_id": g.get("id"), "protocols": ["vless"],
    "volume_gb": 100, "days": 300,
    "quota_period": "daily", "quota_period_volume_gb": 1,
}), OWNER)
ug2 = json.loads(b) if st == 200 else {}
check("explicit quota beats group default", st == 200
      and ug2.get("quota_period") == "daily"
      and ug2.get("quota_period_volume_gb") == 1, f"{st}")

# ---- gate blocks at the periodic cap -------------------------------------------
# uq has daily/2GB and 0 used: push used to 2, then sub fetch must 404
st, _, _ = req("PATCH", f"/api/users/{uq['id']}", json.dumps({"used_gb": 2}), OWNER)
st, _, b = req("GET", "/api/users?q=" + UQ, headers=OWNER)
uq_row = (json.loads(b).get("items") or [{}])[0]
tok = uq_row.get("token", "")
st, _, _ = req("GET", f"/sub/{tok}", headers={"User-Agent": "zefira-quota2/1.0"})
check("periodic cap blocks the subscription (404)", st == 404, f"{st}")
# backdate anchor → roll → used 0 → sub works again
con = db()
old = datetime.utcnow() - timedelta(days=2)
con.execute("UPDATE vpn_users SET quota_reset_anchor=? WHERE username=?", (old.strftime("%Y-%m-%d %H:%M:%S"), UQ))
con.commit()
con.close()
st, _, _ = req("GET", f"/sub/{tok}", headers={"User-Agent": "zefira-quota2/1.0"})
check("after cycle roll the subscription serves again", st == 200, f"{st}")
st, _, b = req("GET", "/api/users?q=" + UQ, headers=OWNER)
it = (json.loads(b).get("items") or [{}])[0]
check("rolled: used 0, lifetime 4 (2 set + 2 rolled)",
      abs((it.get("used_gb") or 0)) < 1e-6
      and abs((it.get("total_used_gb") or 0) - 4) < 1e-6,
      f"used={it.get('used_gb')} lifetime={it.get('total_used_gb')}")

# ---- concurrent roll: the single-claim UPDATE must not double-apply --------
# Six parallel /sub fetches against one expired anchor. The invariant read
# straight from the DB afterwards (no API call that could roll for us):
# used zeroed, lifetime moved exactly once, anchor in the future.
UQ2 = "pqc" + uuid.uuid4().hex[:8]
st, _, b = req("POST", "/api/users", json.dumps({
    "username": UQ2, "protocols": ["vless"], "volume_gb": 100, "days": 300,
    "quota_period": "daily", "quota_period_volume_gb": 5,
}), OWNER)
u2 = json.loads(b) if st == 200 else {}
req("PATCH", f"/api/users/{u2['id']}", json.dumps({"used_gb": 3}), OWNER)
st, _, b = req("GET", "/api/users?q=" + UQ2, headers=OWNER)
tok2 = ((json.loads(b).get("items") or [{}])[0]).get("token", "") if st == 200 else ""
con = db()
con.execute("UPDATE vpn_users SET quota_reset_anchor=? WHERE username=?",
            ((datetime.utcnow() - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S"), UQ2))
con.commit()
con.close()
codes = []


def _hit():
    codes.append(req("GET", f"/sub/{tok2}",
                     headers={"User-Agent": "zefira-quota2/1.0"})[0])


threads = [threading.Thread(target=_hit) for _ in range(6)]
[t.start() for t in threads]
[t.join() for t in threads]
con = db()
row = con.execute(
    "SELECT used_gb, total_used_gb, quota_reset_anchor FROM vpn_users WHERE username=?",
    (UQ2,)).fetchone()
con.close()
check("concurrent fetch does not 500", all(c not in (0, 500) for c in codes), str(codes))
check("concurrent fetch still serves", 200 in codes, str(codes))
check("concurrent roll moves usage exactly once",
      row is not None and abs(row[0] or 0) < 1e-6 and abs((row[1] or 0) - 6) < 1e-6
      and row[2] and str(row[2]) > datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
      f"row={row}")

# ---- cleanup -------------------------------------------------------------------
for name in (n1, UQ, UG, UG2, UQ2):
    con = db()
    row = con.execute("SELECT id FROM vpn_users WHERE username=?", (name,)).fetchone()
    con.close()
    if row:
        req("DELETE", f"/api/users/{row[0]}", headers=OWNER)
if g.get("id"):
    req("DELETE", f"/api/groups/{g['id']}", headers=OWNER)

passed = sum(1 for _, ok, _ in results if ok)
failed = sum(1 for _, ok, _ in results if not ok)
print(f"\n=== {passed}/{len(results)} passed ===")
for name, ok, detail in results:
    if not ok:
        print(f"  FAILED: {name}  ({detail})")
sys.exit(1 if failed else 0)
