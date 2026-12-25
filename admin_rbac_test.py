"""
TASK 001-B: multi-admin + RBAC acceptance suite.

TASK 003-G isolation: with no live target this suite starts its OWN panel
from a guarded temporary workspace (fresh, empty database; the owner
fixture is created by the test) and every direct DB touch goes to that
workspace's database. With an explicit live target (the run_all_tests.py
contract) it tests that panel, but the direct-DB path is still decided by
the central guard BEFORE the first login: in a real checkout the suite
refuses (exit 2) instead of ever opening instance/zefira.db for writing;
on a disposable copy under the temp directory the copy's own instance
database is allowed, exactly as in attack_test.py. ZEFIRA_TEST_DB_PATH
may name the live panel's database explicitly; it is guard-validated the
same way and there is never a fallback to the real instance.
Run (isolated):  admin_rbac_test.py
Run (live):       admin_rbac_test.py http://127.0.0.1:8011 admin PASSWORD
"""
import atexit
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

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
        WS, _panel_instance = test_isolation.panel_workspace("zefira_rbac_")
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
    PASSWORD = "RbacIsolated2026"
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
    h = {"User-Agent": "zefira-rbac/1.0"}
    if method not in ("GET", "HEAD", "OPTIONS"):
        # The panel's CSRF gate refuses mutating /api calls without this.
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
    """-> (status, auth-headers) ; auth-headers empty on failure."""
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


print(f"=== ADMIN/RBAC SUITE -> {BASE} ===")

# ---- owner baseline --------------------------------------------------------
st, OWNER = login(ADMIN, PASSWORD)
check("owner login", st == 200, f"{st}")
if st != 200:
    sys.exit(2)

st, _, b = req("GET", "/api/me", headers=OWNER)
me = {}
try:
    me = json.loads(b)
except Exception:
    pass
check("owner /api/me reports role", me.get("role") == "owner", str(me.get("role")))

st, _, b = req("GET", "/api/admins", headers=OWNER)
admins = json.loads(b) if st == 200 else []
check("owner lists admins", st == 200 and len(admins) >= 1, f"{st}")
check("migrated bootstrap admin is owner + active",
      any(a["role"] == "owner" and a["is_active"] for a in admins), str(admins))

# migration backfill straight from the database
try:
    con = db()
    roles = con.execute("SELECT username, role, is_active FROM admins").fetchall()
    con.close()
    check("DB backfill: every admin row has role", all(r[1] in
          ("owner", "admin", "reseller", "support", "viewer") for r in roles), str(roles))
except Exception as exc:
    check("DB backfill inspection", False, str(exc))

# ---- create an admin-role account ------------------------------------------
APASS = "RbacTest2026x"
AUSER = "rb_admin_" + uuid.uuid4().hex[:6]
VUSER = "rb_view_" + uuid.uuid4().hex[:6]
RUSER = "rb_res_" + uuid.uuid4().hex[:6]

st, _, b = req("POST", "/api/admins", json.dumps(
    {"username": AUSER, "password": APASS, "role": "admin"}), OWNER)
check("owner creates admin-role account", st == 200, f"{st} {b[:120]!r}")
created = json.loads(b) if st == 200 else {}
check("created admin is lowercase + active",
      created.get("username") == AUSER and created.get("is_active") is True, str(created))

st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": AUSER, "password": APASS, "role": "admin"}), OWNER)
check("duplicate admin username -> 409", st == 409, f"{st}")

st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": "rb_weak_" + uuid.uuid4().hex[:6], "password": "short", "role": "admin"}), OWNER)
check("weak password rejected (422)", st == 422, f"{st}")

st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": "rb_bad_" + uuid.uuid4().hex[:6], "password": APASS, "role": "superuser"}), OWNER)
check("unknown role rejected (422)", st == 422, f"{st}")

st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": "rb_x_" + uuid.uuid4().hex[:6], "password": APASS, "role": "admin"}),
    {"Cookie": "zefira_session=forged.invalid"})
check("unauthenticated admin create -> 401", st == 401, f"{st}")

# ---- admin-role authorization ----------------------------------------------
st, A = login(AUSER, APASS)
check("admin-role login", st == 200, f"{st}")

st, _, b = req("GET", "/api/me", headers=A)
try:
    me_a = json.loads(b)
except Exception:
    me_a = {}
check("admin role reflected in /api/me", me_a.get("role") == "admin", str(me_a.get("role")))

st, _, _ = req("GET", "/api/users", headers=A)
check("admin CAN list users", st == 200, f"{st}")
st, _, _ = req("POST", "/api/users", json.dumps(
    {"username": "rbu" + uuid.uuid4().hex[:8], "protocols": ["vless"],
     "volume_gb": 5, "days": 30}), A)
check("admin CAN create a user", st == 200, f"{st}")
st, _, _ = req("PUT", "/api/settings", json.dumps({}), A)
check("admin CANNOT change settings (403)", st == 403, f"{st}")
st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": "rb_nope_" + uuid.uuid4().hex[:6], "password": APASS, "role": "admin"}), A)
check("admin CANNOT create admins (403)", st == 403, f"{st}")
st, _, _ = req("POST", "/api/backup", json.dumps({"confirm": True}), A)
check("admin CANNOT download backup (403)", st == 403, f"{st}")
st, _, _ = req("GET", "/api/update/status", headers=A)
check("admin CANNOT read update status (403)", st == 403, f"{st}")
st, _, _ = req("GET", "/api/audit", headers=A)
check("admin CAN read audit (200)", st == 200, f"{st}")
st, _, _ = req("GET", "/api/api-tokens", headers=A)
check("admin CANNOT manage API tokens (403)", st == 403, f"{st}")
st, _, _ = req("POST", "/api/restore-encrypted", json.dumps({}), A)
check("admin CANNOT restore (403)", st == 403, f"{st}")

st, _, b = req("GET", "/api/audit", headers=OWNER)
audit_text = b.decode("utf-8", "replace") if st == 200 else ""
check("PERMISSION_DENIED audited", "PERMISSION_DENIED" in audit_text, "")

# ---- viewer role: read-only, deny-by-default -------------------------------
st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": VUSER, "password": APASS, "role": "viewer"}), OWNER)
check("owner creates viewer account", st == 200, f"{st}")
st, V = login(VUSER, APASS)
check("viewer login", st == 200, f"{st}")
st, _, _ = req("GET", "/api/users", headers=V)
check("viewer CAN list users (200)", st == 200, f"{st}")
st, _, _ = req("POST", "/api/users", json.dumps(
    {"username": "rbv" + uuid.uuid4().hex[:8], "protocols": ["vless"],
     "volume_gb": 5, "days": 30}), V)
check("viewer CANNOT create users (403)", st == 403, f"{st}")
st, _, _ = req("GET", "/api/templates", headers=V)
check("viewer CANNOT read templates (403)", st == 403, f"{st}")
st, _, _ = req("PATCH", "/api/users/999999", json.dumps({"is_active": True}), V)
check("viewer CANNOT patch users (403)", st == 403, f"{st}")

# ---- reseller: phase-1 deny-by-default --------------------------------------
st, _, _ = req("POST", "/api/admins", json.dumps(
    {"username": RUSER, "password": APASS, "role": "reseller"}), OWNER)
check("owner creates reseller account", st == 200, f"{st}")
st, R = login(RUSER, APASS)
check("reseller login", st == 200, f"{st}")
# TASK 001-C: the reseller list is SCOPED, not denied — a reseller sees only
# the customers it owns (none yet).
st, _, b = req("GET", "/api/users", headers=R)
try:
    rlist0 = json.loads(b)
except Exception:
    rlist0 = {}
check("reseller list is scoped (200, zero own rows)", st == 200
      and rlist0.get("total") == 0 and not rlist0.get("items"), f"{st} {rlist0}")

# ---- last-owner protection ---------------------------------------------------
owner_id = None
st, _, b = req("GET", "/api/admins", headers=OWNER)
for a in json.loads(b) if st == 200 else []:
    if a["username"] == ADMIN:
        owner_id = a["id"]
check("owner row found", owner_id is not None, "")
st, _, _ = req("PATCH", f"/api/admins/{owner_id}", json.dumps({"is_active": False}), OWNER)
check("disabling last owner -> 409", st == 409, f"{st}")
st, _, _ = req("PATCH", f"/api/admins/{owner_id}", json.dumps({"role": "admin"}), OWNER)
check("demoting last owner -> 409", st == 409, f"{st}")

# ---- disable an admin: sessions revoked, login refused ----------------------
st, _, b = req("PATCH", f"/api/admins/{created.get('id')}",
               json.dumps({"is_active": False}), OWNER)
check("owner disables admin account", st == 200, f"{st} {b[:120]!r}")
st, _, _ = req("GET", "/api/users", headers=A)
check("disabled admin's live session revoked (401)", st == 401, f"{st}")
st, _hd = login(AUSER, APASS)
check("disabled admin cannot log in (401)", st == 401, f"{st}")
st, _, _ = req("PATCH", f"/api/admins/{created.get('id')}",
               json.dumps({"is_active": True}), OWNER)
check("owner re-enables admin", st == 200, f"{st}")
st, A = login(AUSER, APASS)
check("re-enabled admin can log in", st == 200, f"{st}")

# ---- role change revokes live sessions --------------------------------------
st, _, _ = req("PATCH", f"/api/admins/{created.get('id')}",
               json.dumps({"role": "viewer"}), OWNER)
check("owner changes admin role -> viewer", st == 200, f"{st}")
st, _, _ = req("GET", "/api/users", headers=A)
check("old session invalid after role change (401)", st == 401, f"{st}")
st, V2 = login(AUSER, APASS)
check("new session has viewer powers", st == 200 and
      req("POST", "/api/users", json.dumps(
          {"username": "rbz" + uuid.uuid4().hex[:8], "protocols": ["vless"],
           "volume_gb": 5, "days": 30}), V2)[0] == 403, f"{st}")

# ---- disabled admin's API token authenticates nobody ------------------------
st, _, b = req("POST", "/api/api-tokens", json.dumps(
    {"name": "rbac-tok-" + uuid.uuid4().hex[:6], "password_confirm": PASSWORD}), OWNER)
tok_created = json.loads(b) if st == 200 else {}
token_value = tok_created.get("token_once", "")
check("owner creates API token", st == 200 and bool(token_value), f"{st} {b[:120]!r}")
st, _, _ = req("GET", "/api/users", headers={"Authorization": f"Bearer {token_value}"})
check("token works while owner active (200)", st == 200, f"{st}")

# ---- disabled admin's OWN token authenticates nobody -------------------------
# Tokens are minted BY the caller, so the second owner mints its own token;
# then the first owner disables it and the token must die with the account.
st, _, b = req("POST", "/api/admins", json.dumps(
    {"username": "rb_own_" + uuid.uuid4().hex[:6], "password": APASS, "role": "owner"}), OWNER)
o2 = json.loads(b) if st == 200 else {}
check("second owner created", st == 200, f"{st}")
st, O2 = login(o2.get("username"), APASS)
check("second owner logs in", st == 200, f"{st}")
st, _, b = req("POST", "/api/api-tokens", json.dumps(
    {"name": "rbac-tok2-" + uuid.uuid4().hex[:6], "password_confirm": APASS}), O2)
tok2 = json.loads(b).get("token_once", "") if st == 200 else ""
check("owner2 mints its own token", st == 200 and bool(tok2), f"{st}")
st, _, _ = req("GET", "/api/users", headers={"Authorization": f"Bearer {tok2}"})
check("owner2 token works before disable (200)", st == 200, f"{st}")
st, _, _ = req("PATCH", f"/api/admins/{o2.get('id')}",
               json.dumps({"is_active": False}), OWNER)
check("owner disables second owner (guard satisfied)", st == 200, f"{st}")
st, _, _ = req("GET", "/api/users", headers={"Authorization": f"Bearer {tok2}"})
check("token of disabled admin -> 401", st == 401, f"{st}")
st, _, _ = req("GET", "/api/users", headers={"Authorization": f"Bearer {token_value}"})
check("first owner's token still works (200)", st == 200, f"{st}")

# ---- password reset by owner -------------------------------------------------
NEWPW = "FreshPass2026z"
st, _, _ = req("POST", f"/api/admins/{created.get('id')}/set-password",
               json.dumps({"new_password": NEWPW}), OWNER)
check("owner resets admin password", st == 200, f"{st}")
st, _hd = login(AUSER, APASS)
check("old password dead after reset (401)", st == 401, f"{st}")
st, _new = login(AUSER, NEWPW)
check("new password works", st == 200, f"{st}")

# ---- unknown role: fail closed ----------------------------------------------
# Login itself does not read the role (a corrupt role is not a credential
# problem); the deny happens at require_admin. Expect: login 200, then every
# capability endpoint refuses, and /api/me reports an empty role.
con = db()
con.execute("UPDATE admins SET role='warlord' WHERE username=?", (AUSER,))
con.commit()
con.close()
st, W = login(AUSER, NEWPW)
check("corrupt-role account still authenticates (200)", st == 200, f"{st}")
st, _, _ = req("GET", "/api/users", headers=W)
check("corrupt-role account denied everywhere (403)", st == 403, f"{st}")
st, _, b = req("GET", "/api/me", headers=W)
try:
    me_w = json.loads(b)
except Exception:
    me_w = {"_raw": b[:120].decode("utf-8", "replace")}
check("corrupt role reports empty in /api/me", me_w.get("role") == "", str(me_w.get("role")))

# ---- owner keeps full power (regression) --------------------------------------
st, _, _ = req("PUT", "/api/settings", json.dumps({}), OWNER)
check("owner settings PUT reaches validation (422 on empty body, not 403)",
      st in (200, 422), f"{st}")

# ---- TASK 001-C: reseller management, isolation and allocation limits ------
st, _, b = req("GET", "/api/users", headers=OWNER)
owner_list = json.loads(b) if st == 200 else {}
owner_user = next((u for u in owner_list.get("items", [])
                   if u.get("owner_admin_id") is None), None)
check("owner's own customers are panel-level (owner_admin_id null)",
      owner_user is not None, "")
st, _, b = req("GET", "/api/users", headers=R)
try:
    rlist = json.loads(b)
except Exception:
    rlist = {}
check("reseller does NOT see the owner's customer",
      owner_user is None
      or all(u["id"] != owner_user["id"] for u in rlist.get("items", [])), "")

# reseller creates its own customer: stamped with its own id
st, _, b = req("GET", "/api/admins", headers=OWNER)
adm_rows = json.loads(b) if st == 200 else []
r_id = next((a["id"] for a in adm_rows if a["username"] == RUSER), None)
st, _, b = req("POST", "/api/users", json.dumps(
    {"username": "rr" + uuid.uuid4().hex[:8], "protocols": ["vless"],
     "volume_gb": 5, "days": 30}), R)
rr_user = json.loads(b) if st == 200 else {}
check("reseller creates a customer", st == 200, f"{st} {b[:120]!r}")
check("created customer is owned by the reseller",
      r_id is not None and rr_user.get("owner_admin_id") == r_id,
      f"owner_admin_id={rr_user.get('owner_admin_id')} r_id={r_id}")

# reseller edits its own customer (volume top-up within no limit)
st, _, _ = req("PATCH", f"/api/users/{rr_user.get('id')}",
               json.dumps({"add_volume_gb": 2}), R)
check("reseller tops up its own customer", st == 200, f"{st}")
# ...but never the usage counters
st, _, _ = req("PATCH", f"/api/users/{rr_user.get('id')}",
               json.dumps({"add_used_gb": 1}), R)
check("reseller cannot write usage counters (403)", st == 403, f"{st}")
st, _, _ = req("DELETE", f"/api/users/{rr_user.get('id')}", headers=R)
check("reseller cannot delete customers (403)", st == 403, f"{st}")
st, _, _ = req("POST", f"/api/users/{rr_user.get('id')}/reset-usage", json.dumps({}), R)
check("reseller cannot reset usage (403)", st == 403, f"{st}")

# ---- data isolation between two resellers -----------------------------------
st, _, b = req("POST", "/api/admins", json.dumps(
    {"username": "rb_res2_" + uuid.uuid4().hex[:6], "password": APASS,
     "role": "reseller"}), OWNER)
r2 = json.loads(b) if st == 200 else {}
st, R2 = login(r2.get("username"), APASS)
check("second reseller logs in", st == 200, f"{st}")
st, _, _ = req("PATCH", f"/api/users/{rr_user.get('id')}",
               json.dumps({"is_active": False}), R2)
check("reseller B cannot patch reseller A's customer (404)", st == 404, f"{st}")
st, _, _ = req("GET", f"/api/users/{rr_user.get('id')}/qr", headers=R2)
check("reseller B cannot read reseller A's QR (404)", st == 404, f"{st}")
st, _, _ = req("GET", f"/api/users/by-username/{rr_user.get('username')}", headers=R2)
check("reseller B cannot look up reseller A's customer (404)", st == 404, f"{st}")
st, _, _ = req("GET", f"/api/users/{rr_user.get('id')}/config", headers=R2)
check("reseller B cannot download reseller A's config (404)", st == 404, f"{st}")

# ---- allocation limits ------------------------------------------------------
LIM1 = "rb_lim1_" + uuid.uuid4().hex[:6]
st, _, b = req("POST", "/api/admins", json.dumps(
    {"username": LIM1, "password": APASS, "role": "reseller",
     "max_users": 1, "max_total_volume_gb": 8}), OWNER)
lim1 = json.loads(b) if st == 200 else {}
check("owner creates reseller with limits", st == 200
      and lim1.get("max_users") == 1 and lim1.get("max_total_volume_gb") == 8,
      f"{st} {lim1}")
st, L = login(LIM1, APASS)
st, _, b = req("POST", "/api/users", json.dumps(
    {"username": "l1" + uuid.uuid4().hex[:8], "protocols": ["vless"],
     "volume_gb": 5, "days": 30}), L)
l1u = json.loads(b) if st == 200 else {}
check("first user inside limits OK", st == 200, f"{st}")
st, _, _ = req("POST", "/api/users", json.dumps(
    {"username": "l2" + uuid.uuid4().hex[:8], "protocols": ["vless"],
     "volume_gb": 2, "days": 30}), L)
check("second user exceeds max_users -> 403", st == 403, f"{st}")
st, _, _ = req("PATCH", f"/api/users/{l1u.get('id')}",
               json.dumps({"add_volume_gb": 4}), L)
check("top-up exceeding max_total_volume_gb -> 403", st == 403, f"{st}")
st, _, _ = req("PATCH", f"/api/users/{l1u.get('id')}",
               json.dumps({"set_volume_gb": 9}), L)
check("absolute volume above allocation -> 403", st == 403, f"{st}")
st, _, _ = req("PATCH", f"/api/users/{l1u.get('id')}",
               json.dumps({"add_volume_gb": 3}), L)
check("top-up within allocation OK (8/8 exactly)", st == 200, f"{st}")

# a reseller can never raise its own limits
st, _, _ = req("PATCH", f"/api/admins/{lim1.get('id')}",
               json.dumps({"max_users": 100}), L)
check("reseller cannot raise own limits (403)", st == 403, f"{st}")
# ...and the owner can
st, _, _ = req("PATCH", f"/api/admins/{lim1.get('id')}",
               json.dumps({"max_users": 50}), OWNER)
check("owner adjusts reseller limits", st == 200, f"{st}")

# ---- the reseller's own report ----------------------------------------------
st, _, b = req("GET", "/api/my/stats", headers=R)
try:
    myst = json.loads(b)
except Exception:
    myst = {}
check("reseller's own stats report", st == 200 and myst.get("total_users", 0) >= 1
      and myst.get("volume_total_gb", 0) >= 5, f"{st} {myst}")
st, _, _ = req("GET", "/api/stats", headers=R)
check("reseller cannot read GLOBAL stats (403)", st == 403, f"{st}")
st, _, b = req("GET", "/api/my/stats", headers=R2)
try:
    myst2 = json.loads(b)
except Exception:
    myst2 = {}
check("reseller B's report does not include reseller A's rows",
      st == 200 and myst2.get("total_users") == 0, f"{st} {myst2}")

# ---- cleanup: leave the panel as found ----------------------------------------
try:
    con = db()
    con.execute("DELETE FROM admins WHERE username IN (?,?,?,?)",
                (AUSER, VUSER, RUSER, o2.get("username")))
    con.execute("DELETE FROM admins WHERE username LIKE 'rb_%' "
                "OR username LIKE 'rb\\_%' ESCAPE '\\' OR username = ?",
                (LIM1,))
    con.execute("DELETE FROM api_tokens WHERE name LIKE 'rbac-tok%'")
    con.commit()
    con.close()
except Exception:
    pass

passed = sum(1 for _, ok, _ in results if ok)
failed = sum(1 for _, ok, _ in results if not ok)
print(f"\n=== {passed}/{len(results)} passed ===")
for name, ok, detail in results:
    if not ok:
        print(f"  FAILED: {name}  ({detail})")
sys.exit(1 if failed else 0)

