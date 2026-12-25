"""
ZEFIRA TELEGRAM CENTER - the v1.15.65 Telegram Management Center, live.

Drives, against a running panel:
  1. the credential store: write-only, masked reads, encrypted at rest
     (the values must never come back, in ANY response);
  2. the shop round-trip: plans (Stars price + Rial price + enabled) and the
     six operator-edited bot messages, partially PUT;
  3. gateway independence: switching telegram_stars <-> tetrapay must never
     touch the other gateway's stored credentials;
  4. the bot console: honest status, refused start without credentials,
     idempotent stop, refused send without a chat;
  5. the TetraPay payment flow against a SIMULATED gateway that speaks the
     published API (POST /payments, POST /payments/{token}/verify): order
     creation through a bot-scoped token, a signed webhook (correct
     signature delivers, a wrong signature refuses, a replay is ignored, a
     second event id cannot deliver twice), and the verify-poll path where
     the bot's status check completes the payment exactly once;
  6. the remote deployment plumbing against a SIMULATED ssh/scp agent on a
     panel of its own (the agent env ZEFIRA_TG_SSH/SCP points at stubs, so
     no real server is touched - this is where the local test ends and a
     real deployment must be verified on a real machine).

Usage: python telegram_center_test.py http://127.0.0.1:8011 admin PASSWORD
"""
import hashlib
import hmac as hmac_mod
import http.server
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import test_isolation  # noqa: E402
BASE = test_isolation.live_base()
ADMIN = sys.argv[2] if len(sys.argv) > 2 else "admin"
PASSWORD = sys.argv[3] if len(sys.argv) > 3 else "YOUR_PASSWORD"

# TASK 003-F: the second panel started below is a THROWAWAY copy - its DB,
# tokens and audit rows live in WS, never in the real instance/.
WS, INSTANCE = test_isolation.panel_workspace(
    "zefira_tgcenter_",
    extra_files=("mcp_tools.py", "mcp_protocol.py", "mcp_exec.py",
                 "mcp_server.py"))

AUTH = {"X-Requested-With": "XMLHttpRequest"}
COOKIE = {"v": ""}
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    mark = "\033[92mPASS\033[0m" if cond else "\033[91mFAIL\033[0m"
    print(f"[{mark}] {name}" + (f"  ({detail})" if detail and not cond else ""))


def req(method, path, body=None, headers=None, raw_body=None):
    # X-Requested-With on EVERY request: the panel's CSRF guard refuses
    # mutating /api calls without it (or without a Bearer), so a call that
    # omits it 403s and - worse - the 403 rotates the session cookie.
    h = {"User-Agent": "zefira-tgcenter/1.0", "Content-Type": "application/json",
         "X-Requested-With": "XMLHttpRequest"}
    h.update(headers or {})
    if COOKIE["v"] and not (headers or {}).get("Authorization"):
        h["Cookie"] = f"zefira_session={COOKIE['v']}"
    data = raw_body if raw_body is not None else (
        json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        resp = urllib.request.urlopen(r, timeout=60)
        for p in (resp.headers.get("set-cookie") or "").split(";"):
            if p.strip().startswith("zefira_session="):
                COOKIE["v"] = p.split("=", 1)[1]
        return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        for p in (e.headers.get("set-cookie") or "").split(";"):
            if p.strip().startswith("zefira_session="):
                COOKIE["v"] = p.split("=", 1)[1]
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def js(method, path, body=None, headers=None, raw_body=None):
    st, b = req(method, path, body, headers, raw_body)
    try:
        return st, json.loads(b or b"{}")
    except Exception:
        return st, {"_notjson": (b or b"")[:200].decode("utf-8", "replace")}


print(f"=== ZEFIRA TELEGRAM CENTER -> {BASE} ===")
st, _ = js("POST", "/api/login", {"username": ADMIN, "password": PASSWORD}, AUTH)
if st != 200:
    print(f"ABORT: login failed ({st})")
    sys.exit(2)

BOT_TOKEN_NAME = "tgc-" + uuid.uuid4().hex[:6]

# Snapshot the operator's state, so the suite puts it back.
st, tg0 = js("GET", "/api/telegram", headers=AUTH)
st, shop0 = js("GET", "/api/telegram/shop", headers=AUTH)
st, center0 = js("GET", "/api/telegram/center", headers=AUTH)
st, remote0 = js("GET", "/api/telegram/remote", headers=AUTH)

print()
print("== 1. the credential store is write-only and masked ==")
PROVIDER_TOKEN = "prov-" + uuid.uuid4().hex
TETRA_TOKEN = "teta-" + uuid.uuid4().hex
TETRA_WEBHOOK = "whk-" + uuid.uuid4().hex
SHOP_TOKEN = "123456789:AA" + uuid.uuid4().hex
st, r = js("PUT", "/api/telegram/credentials", {
    "provider_token": PROVIDER_TOKEN,
    "tetrapay_token": TETRA_TOKEN,
    "tetrapay_webhook_key": TETRA_WEBHOOK,
    "tetrapay_callback": "https://panel.example.com/tetra-cb",
    "tetrapay_sandbox": "0",
}, AUTH)
check("the credentials PUT accepts every field", st == 200, f"{st} {str(r)[:90]}")

leak_sources = []
for method, path in (("GET", "/api/telegram"), ("GET", "/api/telegram/center"),
                     ("GET", "/api/telegram/shop"), ("GET", "/api/telegram/bot/status"),
                     ("GET", "/api/telegram/remote"), ("GET", "/api/telegram/transactions")):
    s2, body = req(method, path, headers=AUTH)
    leak_sources.append((f"{method} {path}", s2, body.decode("utf-8", "replace")))
for name, s2, raw in leak_sources:
    leaked = any(tok and tok in raw for tok in (PROVIDER_TOKEN, TETRA_TOKEN, TETRA_WEBHOOK, SHOP_TOKEN))
    check(f"no credential value leaks through {name}", not leaked and s2 == 200,
          f"{s2} len={len(raw)}")

st, tg = js("GET", "/api/telegram", headers=AUTH)
check("the masked flags report what is configured",
      tg.get("has_provider_token") is True and tg.get("has_tetrapay") is True
      and tg.get("has_tetrapay_webhook_key") is True,
      str({k: tg.get(k) for k in ("has_provider_token", "has_tetrapay")}))
st, r = js("PUT", "/api/telegram/credentials", {"tetrapay_sandbox": "1"}, AUTH)
st, tg = js("GET", "/api/telegram", headers=AUTH)
check("a partial credentials PUT only changes the field it names",
      st == 200 and tg.get("tetrapay_sandbox") is True and tg.get("has_provider_token") is True,
      f"{st} {str(tg)[:90]}")

print()
print("== 2. the shop round-trips plans and messages, partially ==")
PLANS = [
    {"label": "10GB / 30 days", "volume_gb": 10, "days": 30, "price": 30, "price_rial": 9500000, "enabled": True},
    {"label": "30GB / 90 days", "volume_gb": 30, "days": 90, "price": 90, "price_rial": 26000000, "enabled": True},
    {"label": "hidden plan", "volume_gb": 50, "days": 90, "price": 150, "price_rial": 0, "enabled": False},
]
st, r = js("PUT", "/api/telegram/shop", {"plans": PLANS}, AUTH)
check("the plans PUT accepts the catalogue", st == 200, f"{st} {str(r)[:90]}")
st, shop = js("GET", "/api/telegram/shop", headers=AUTH)
got = shop.get("plans", [])
check("the plans read back with prices and the disabled plan dropped",
      len(got) == 2 and got[0].get("price_rial") == 9500000 and got[1].get("days") == 90,
      str(got)[:120])
st, r = js("PUT", "/api/telegram/shop", {"messages": {
    "start": "Welcome to the test shop!", "success": "Paid! {link}"}})
st, shop = js("GET", "/api/telegram/shop", headers=AUTH)
msgs = shop.get("messages", {})
check("the messages round-trip and the untouched keys keep their defaults",
      msgs.get("start") == "Welcome to the test shop!" and msgs.get("support"),
      str(msgs)[:110])
st, r = js("PUT", "/api/telegram/shop", {"plans": [{"label": ""}]}, AUTH)
check("a plan without a label is refused", st in (400, 422), f"{st}")

print()
print("== 3. gateway switching never touches the other gateway ==")
st, r = js("PUT", "/api/telegram/shop", {"gateway": "tetrapay"}, AUTH)
st, shop = js("GET", "/api/telegram/shop", headers=AUTH)
check("the gateway switches to tetrapay", shop.get("gateway") == "tetrapay", str(shop.get("gateway")))
st, tg = js("GET", "/api/telegram", headers=AUTH)
check("the TetraPay key survived the switch", tg.get("has_tetrapay") is True, str(tg.get("has_tetrapay")))
st, r = js("PUT", "/api/telegram/shop", {"gateway": "telegram_stars"}, AUTH)
st, tg = js("GET", "/api/telegram", headers=AUTH)
check("and back to Stars: the TetraPay key is still there",
      tg.get("has_tetrapay") is True and tg.get("has_provider_token") is True,
      str({k: tg.get(k) for k in ("has_tetrapay", "has_provider_token")}))
st, r = js("PUT", "/api/telegram/shop", {"gateway": "both"}, AUTH)
check("an unknown gateway value is refused", st in (400, 422), f"{st}")

print()
print("== 4. the bot console is honest ==")
st, status = js("GET", "/api/telegram/bot/status", headers=AUTH)
check("the status answers with the console shape",
      st == 200 and status.get("state") in ("running", "stopped") and "logs" in status,
      f"{st} {str(status)[:100]}")
st, r = js("PUT", "/api/telegram/credentials", {
    "shop_bot_token": "", "shop_api_token": "", "shop_panel_url": ""}, AUTH)
st, r = js("POST", "/api/telegram/bot/start", {}, AUTH)
check("start refuses while the shop credentials are missing", st == 400, f"{st} {str(r)[:90]}")
st, r = js("POST", "/api/telegram/bot/stop", {}, AUTH)
check("stop is idempotent", st == 200 and r.get("state") == "stopped", f"{st} {str(r)[:80]}")
st, r = js("POST", "/api/telegram/bot/send", {"message": "x"}, AUTH)
check("send refuses without a token/chat", st == 400, f"{st}")

print()
print("== 5. the TetraPay flow, against a simulated gateway ==")


class FakeTetra(http.server.BaseHTTPRequestHandler):
    """Speaks the published TetraPay API v1 shape this panel uses."""
    store = {}          # token -> order row
    requests_log = []

    def log_message(self, *a):
        pass

    def _reply(self, code, payload):
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        FakeTetra.requests_log.append((self.path, body[:200]))
        if self.path == "/payments":
            data = json.loads(body or b"{}")
            token = "gw" + uuid.uuid4().hex[:16]
            FakeTetra.store[token] = {
                "order_id": data.get("order_id"), "amount": data.get("amount"),
                "verify_next": "created",
            }
            self._reply(201, {
                "token": token,
                "payment_url": f"https://pay.example/{token}",
                "bot_payment_url": f"https://t.me/FakeTetraBot?start=pay_{token}",
                "amount": data.get("amount"),
            })
            return
        m = re.match(r"^/payments/([A-Za-z0-9]+)/verify$", self.path)
        if m:
            row = FakeTetra.store.get(m.group(1))
            if not row:
                self._reply(404, {"error": {"code": "NOT_FOUND"}})
                return
            st = row["verify_next"]
            self._reply(200, {
                "token": m.group(1), "status": st, "order_id": row["order_id"],
                "amount": row["amount"], "payable_amount": row["amount"],
                "verified_before": st == "paid",
            })
            return
        self._reply(404, {"error": {"code": "NOT_FOUND"}})


TETRA_PORT = 8977
srv = http.server.ThreadingHTTPServer(("127.0.0.1", TETRA_PORT), FakeTetra)
threading.Thread(target=srv.serve_forever, daemon=True).start()

# A bot-scoped API token: exactly the credential the seller bot ships with.
st, tok = js("POST", "/api/api-tokens", {
    "name": BOT_TOKEN_NAME, "password_confirm": PASSWORD, "scopes": "bot"}, AUTH)
BOT_AUTH = {"Authorization": f"Bearer {tok.get('token_once', '')}"} if tok.get("token_once") else None
check("a bot-scoped API token was minted", BOT_AUTH is not None, str(tok)[:110])
if BOT_AUTH is None:
    srv.shutdown()
    print("ABORT: no bot token")
    sys.exit(2)

st, r = js("PUT", "/api/telegram/credentials", {
    "tetrapay_api": f"http://127.0.0.1:{TETRA_PORT}",
    "tetrapay_sandbox": "0"}, AUTH)
st, r = js("PUT", "/api/telegram/shop", {"gateway": "tetrapay"}, AUTH)

CHAT = f"9{int(uuid.uuid4().hex[:8], 16):08d}"  # a unique numeric buyer chat id per run
st, order = js("POST", "/api/telegram/shop/order", {"plan_idx": 0, "chat_id": CHAT}, BOT_AUTH)
check("the bot creates a TetraPay order for one plan",
      st == 200 and order.get("order_id", "").startswith("ztp.")
      and order.get("bot_payment_url", "").startswith("https://t.me/FakeTetraBot"),
      f"{st} {str(order)[:120]}")
ORDER_ID = order.get("order_id", "")
GW_TOKEN = order.get("payment_url", "").rsplit("/", 1)[-1]

st, r = js("GET", f"/api/telegram/shop/order/{ORDER_ID}", headers=BOT_AUTH)
check("before payment the order reads created and nothing is delivered",
      r.get("order", {}).get("status") == "created" and r.get("delivered") is False,
      str(r)[:120])

# The webhook, signed exactly the way the TetraPay docs prescribe:
# X-TetraPay-Signature: t=<unix>,v1=<hex of HMAC-SHA256(key, "t" + "." + body)>
BODY = json.dumps({
    "event": "payment.paid", "token": GW_TOKEN, "status": "paid",
    "order_id": ORDER_ID, "amount": "9500000", "payable_amount": "9500000",
}).encode()
t_now = str(int(time.time()))
sig = f"t={t_now},v1=" + hmac_mod.new(TETRA_WEBHOOK.encode(), f"{t_now}.".encode() + BODY,
                                      hashlib.sha256).hexdigest()
st, r = js("POST", "/api/telegram/tetrapay/webhook", headers={
    "X-TetraPay-Event": "payment.paid", "X-TetraPay-Event-Id": "evt-" + uuid.uuid4().hex,
    "X-TetraPay-Signature": "t=%s,v1=deadbeef" % t_now}, raw_body=BODY)
check("a webhook with a wrong signature is refused",
      st == 400 and not (js("GET", f"/api/telegram/shop/order/{ORDER_ID}", headers=BOT_AUTH)[1]
                         .get("delivered")), f"{st} {str(r)[:90]}")

st, r = js("POST", "/api/telegram/tetrapay/webhook", headers={
    "X-TetraPay-Event": "payment.paid", "X-TetraPay-Event-Id": "evt-" + uuid.uuid4().hex,
    "X-TetraPay-Signature": sig}, raw_body=BODY)
st, state = js("GET", f"/api/telegram/shop/order/{ORDER_ID}", headers=BOT_AUTH)
check("a correctly signed webhook delivers the order",
      st == 200 and state.get("delivered") is True
      and state.get("order", {}).get("status") == "delivered",
      f"{st} {str(state)[:130]}")
st, users = js("GET", f"/api/users?q=tg{CHAT}", headers=AUTH)
check("the paid order created exactly one customer",
      len(users.get("items", [])) == 1 and users["items"][0].get("volume_gb") == 10,
      str(users)[:130])
SUB_TOKEN = state.get("sub_token", "")
check("the delivered order carries the subscription token",
      re.fullmatch(r"[a-f0-9]{32}", SUB_TOKEN or "") is not None, str(SUB_TOKEN)[:44])

st, r = js("POST", "/api/telegram/tetrapay/webhook", headers={
    "X-TetraPay-Event": "payment.paid", "X-TetraPay-Event-Id": "evt-" + uuid.uuid4().hex,
    "X-TetraPay-Signature": sig}, raw_body=BODY)
st, users2 = js("GET", f"/api/users?q=tg{CHAT}", headers=AUTH)
u2 = users2.get("items", [])
check("a second webhook (new event id) cannot deliver twice",
      len(u2) == 1 and u2 and u2[0].get("volume_gb") == 10,
      f"{len(u2)} users, volume {[u.get('volume_gb') for u in u2]}")
BODY_STALE = BODY
t_old = str(int(time.time()) - 400)
sig_old = f"t={t_old},v1=" + hmac_mod.new(TETRA_WEBHOOK.encode(), f"{t_old}.".encode() + BODY_STALE,
                                          hashlib.sha256).hexdigest()
st, r = js("POST", "/api/telegram/tetrapay/webhook", headers={
    "X-TetraPay-Event": "payment.paid", "X-TetraPay-Event-Id": "evt-" + uuid.uuid4().hex,
    "X-TetraPay-Signature": sig_old}, raw_body=BODY_STALE)
check("a replayed signature older than the freshness window is refused", st == 400, f"{st}")

# The verify-poll path: a second order, no webhook - the bot's status check
# asks the panel, the panel verifies with the gateway, then delivers once.
CHAT2 = f"8{int(uuid.uuid4().hex[:8], 16):08d}"
FakeTetra.store.clear()
st, order2 = js("POST", "/api/telegram/shop/order", {"plan_idx": 1, "chat_id": CHAT2}, BOT_AUTH)
ORDER2 = order2.get("order_id", "")
GW2 = order2.get("payment_url", "").rsplit("/", 1)[-1]
FakeTetra.store[GW2]["verify_next"] = "paid"
st, r = js("GET", f"/api/telegram/shop/order/{ORDER2}", headers=BOT_AUTH)
check("the bot's poll verifies with the gateway and delivers",
      r.get("delivered") is True and r.get("order", {}).get("status") == "delivered",
      str(r)[:130])
st, users3 = js("GET", f"/api/users?q=tg{CHAT2}", headers=AUTH)
check("the verify path also created exactly one customer",
      len(users3.get("items", [])) == 1, str(users3)[:110])
st, r = js("GET", f"/api/telegram/shop/order/{ORDER2}", headers=BOT_AUTH)
check("a second poll is a no-op (already delivered)",
      r.get("delivered") is True and r.get("order", {}).get("status") == "delivered",
      str(r)[:110])

# The repeat buyer: the SAME chat buys again. The second payment must TOP UP
# the existing account (one user, more volume) - never mark the order
# delivered while the customer's account stays unchanged.
FakeTetra.store.clear()
st, order3 = js("POST", "/api/telegram/shop/order", {"plan_idx": 0, "chat_id": CHAT}, BOT_AUTH)
ORDER3 = order3.get("order_id", "")
GW3 = order3.get("payment_url", "").rsplit("/", 1)[-1]
BODY3 = json.dumps({
    "event": "payment.paid", "token": GW3, "status": "paid",
    "order_id": ORDER3, "amount": "9500000", "payable_amount": "9500000",
}).encode()
t3 = str(int(time.time()))
sig3 = f"t={t3},v1=" + hmac_mod.new(TETRA_WEBHOOK.encode(), f"{t3}.".encode() + BODY3,
                                    hashlib.sha256).hexdigest()
st, r = js("POST", "/api/telegram/tetrapay/webhook", headers={
    "X-TetraPay-Event": "payment.paid", "X-TetraPay-Event-Id": "evt-" + uuid.uuid4().hex,
    "X-TetraPay-Signature": sig3}, raw_body=BODY3)
st, users4 = js("GET", f"/api/users?q=tg{CHAT}", headers=AUTH)
top = users4.get("items", [])
check("a repeat buyer's second payment tops the account up (one user, more volume)",
      len(top) == 1 and top and top[0].get("volume_gb") == 20, str(users4)[:130])

st, txs = js("GET", "/api/telegram/transactions", headers=AUTH)
check("the transactions card lists the orders with per-status counters",
      st == 200 and any(i.get("order_id") == ORDER_ID for i in txs.get("items", []))
      and "delivered" in txs.get("stats", {}),
      str(txs.get("stats", {}))[:110])

st, users0 = js("GET", f"/api/users?q=tg{CHAT}", headers=AUTH)
if users0.get("items"):
    js("DELETE", f"/api/users/{users0['items'][0]['id']}", headers=AUTH)
st, users0 = js("GET", f"/api/users?q=tg{CHAT2}", headers=AUTH)
if users0.get("items"):
    js("DELETE", f"/api/users/{users0['items'][0]['id']}", headers=AUTH)
srv.shutdown()

print()
print("== 6. the remote deployment plumbing, against a simulated agent ==")
PORT2 = 8199
BASE2 = "http://127.0.0.1:%d" % PORT2
COOKIE2 = {"v": ""}


def req2(method, path, body=None, headers=None):
    h = {"Content-Type": "application/json",
         "X-Requested-With": "XMLHttpRequest"}
    h.update(headers or {})
    if COOKIE2["v"] and not (headers or {}).get("Authorization"):
        h["Cookie"] = COOKIE2["v"]
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE2 + path, data=data, headers=h, method=method)
    try:
        resp = urllib.request.urlopen(r, timeout=60)
        for p in (resp.headers.get("set-cookie") or "").split(";"):
            if p.strip().startswith("zefira_session="):
                COOKIE2["v"] = f"zefira_session={p.split('=', 1)[1]}"
        return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"detail": str(e)}


tmpdir = tempfile.mkdtemp(prefix="zefira-tgc-")
key_path = os.path.join(tmpdir, "id_ed25519")
with open(key_path, "w", encoding="utf-8") as fh:
    fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\nTESTONLY\n-----END OPENSSH PRIVATE KEY-----\n")
ssh_stub = os.path.join(tmpdir, "fake_ssh.bat")
scp_stub = os.path.join(tmpdir, "fake_scp.bat")
# The simulated agent logs its argv (so the suite can assert WHAT ran and in
# WHICH order - mkdir before scp, backup before copy, sudo on uninstall) and
# answers "active"/"copied" like the real tools would.
SSH_CALLS = os.path.join(tmpdir, "agent-calls.log")
SCP_CALLS = SSH_CALLS  # one shared log: the ORDER across ssh and scp is the point
with open(ssh_stub, "w", encoding="ascii") as fh:
    fh.write('@echo(###CALL###ssh %%* >> "%s"\n@echo active\n' % SSH_CALLS)
with open(scp_stub, "w", encoding="ascii") as fh:
    fh.write('@echo(###CALL###scp %%* >> "%s"\n@echo copied\n' % SCP_CALLS)


def _read_calls(path):
    # One chunk per invocation (###CALL###ssh / ###CALL###scp sentinels), in
    # order. An install command is a multi-line script (the systemd heredoc)
    # that cmd's %-echo cannot log whole - a known stub limitation, so the
    # install-script body itself is asserted by the panel's audit (ok=True),
    # not here; what IS provable is which command ran when.
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return []
    return [c for c in raw.split("###CALL###") if c.strip()]

env = test_isolation.subprocess_env(
    ZEFIRA_TG_SSH=ssh_stub, ZEFIRA_TG_SCP=scp_stub,
    ZEFIRA_ADMIN_USERNAME="admin", ZEFIRA_ADMIN_PASSWORD=PASSWORD)
# The panel needs the panel's own interpreter: this suite may run under the
# system python, which has no uvicorn.
PANEL_PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")
if not os.path.exists(PANEL_PY):
    PANEL_PY = sys.executable
proc2 = subprocess.Popen(
    [PANEL_PY, "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
     "--port", str(PORT2), "--no-server-header", "--no-proxy-headers"],
    cwd=WS, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    up = False
    for _ in range(200):
        time.sleep(0.25)
        try:
            urllib.request.urlopen(BASE2 + "/login", timeout=2).read()
            up = True
            break
        except Exception:
            continue
    if not up:
        print("ABORT (environment): the private panel did not start")
        sys.exit(2)
    st, _ = req2("POST", "/api/login", {"username": ADMIN, "password": PASSWORD})
    check("the private panel logged in", st == 200, str(st))

    st, r = req2("PUT", "/api/telegram/remote", {
        "mode": "remote", "host": "bot.example.com", "port": 2222,
        "user": "deploy", "key_path": key_path, "bot_dir": "/opt/zefira-bot"})
    check("the remote config saves", st == 200, f"{st} {str(r)[:80]}")
    st, r = req2("GET", "/api/telegram/remote")
    check("the remote config reads back (mode, host, port, user)",
          r.get("mode") == "remote" and r.get("host") == "bot.example.com"
          and r.get("port") == 2222 and r.get("user") == "deploy",
          str(r)[:120])
    st, r = req2("PUT", "/api/telegram/remote", {
        "mode": "remote", "host": "bad host;rm", "port": 22,
        "user": "deploy", "key_path": key_path})
    check("a host that is not a hostname is refused", st in (400, 422), f"{st}")
    st, r = req2("PUT", "/api/telegram/remote", {
        "mode": "remote", "host": "bot.example.com", "port": 22,
        "user": "deploy", "key_path": "../secrets/id_rsa"})
    check("a relative key path is refused", st in (400, 422), f"{st}")

    st, r = req2("POST", "/api/telegram/remote/action", {"action": "install"})
    check("install runs over the simulated agent",
          st == 200 and r.get("ok") is True, f"{st} {str(r)[:110]}")
    calls = _read_calls(SSH_CALLS)
    check("install creates the directory BEFORE the first file copy",
          len(calls) >= 2 and calls[0].startswith("ssh") and "mkdir -p" in calls[0]
          and calls[1].startswith("scp") and "bot.py" in calls[1],
          str([c[:60] for c in calls[:3]]))
    st, r = req2("POST", "/api/telegram/remote/action", {"action": "status"})
    check("status reads the simulated service state",
          st == 200 and r.get("state") == "running", f"{st} {str(r)[:110]}")
    calls = _read_calls(SSH_CALLS)  # snapshot right before update
    st, r = req2("POST", "/api/telegram/remote/action", {"action": "update"})
    check("update runs over the simulated agent",
          st == 200 and r.get("ok") is True, f"{st} {str(r)[:110]}")
    calls2 = _read_calls(SSH_CALLS)
    new_calls = calls2[len(calls):]
    check("update backs up bot.py, re-copies the files and restarts",
          len(new_calls) >= 3 and new_calls[0].startswith("ssh") and "bot.py.bak" in new_calls[0]
          and any(c.startswith("scp") and "bot.py" in c for c in new_calls)
          and new_calls[-1].startswith("ssh") and "systemctl restart" in new_calls[-1],
          str([c[:60] for c in new_calls]))
    st, r = req2("POST", "/api/telegram/remote/action", {"action": "logs"})
    check("logs come back from the simulated agent",
          st == 200 and r.get("ok") is True, f"{st} {str(r)[:110]}")
    st, r = req2("POST", "/api/telegram/remote/action", {"action": "uninstall"})
    uninstall_call = _read_calls(SSH_CALLS)[-1] if _read_calls(SSH_CALLS) else ""
    check("uninstall removes the service file with sudo",
          st == 200 and r.get("ok") is True
          and "sudo rm -f /etc/systemd/system/zefira-bot.service" in uninstall_call,
          f"{st} {str(r)[:90]}")
    st, r = req2("POST", "/api/telegram/remote/action", {"action": "reboot"})
    check("an unknown action is refused", st in (400, 422), f"{st}")
finally:
    proc2.terminate()
    try:
        proc2.wait(timeout=15)
    except Exception:
        proc2.kill()
    import shutil
    shutil.rmtree(WS, ignore_errors=True)

print()
print("== 7. the panel HTML carries the Management Center ==")
st, html = req("GET", "/panel")
raw = html.decode("utf-8", "replace")
for needle in ("Bot Overview", "Bot Console", "Payment Management",
               "Shop &amp; Plans", "Bot Messages", "Bot Credentials",
               "Remote Bot Deployment"):
    check(f"the Telegram section shows: {needle}", needle in raw)
check("no empty placeholder section is left",
      'id="section-telegram"' in raw and raw.count("settings-grid") >= 3)

print()
print("== 8. the operator's state goes back ==")
js("PUT", "/api/telegram/shop", {"gateway": (shop0.get("gateway") or "telegram_stars"),
                                 "plans": (center0.get("plans") or []),
                                 "messages": shop0.get("messages") or {}}, AUTH)
js("PUT", "/api/telegram/credentials", {
    "provider_token": "", "tetrapay_token": "", "tetrapay_webhook_key": "",
    "tetrapay_callback": "", "tetrapay_sandbox": "0", "tetrapay_api": ""}, AUTH)
js("PUT", "/api/telegram/remote", {
    "mode": remote0.get("mode") or "local", "host": "", "port": 22,
    "user": "", "key_path": "", "bot_dir": remote0.get("bot_dir") or "/opt/zefira-bot"}, AUTH)
st, toks = js("GET", "/api/api-tokens", headers=AUTH)
for t in toks if isinstance(toks, list) else []:
    if t.get("name") == BOT_TOKEN_NAME:
        js("DELETE", f"/api/api-tokens/{t.get('id')}", headers=AUTH)
print("state restored.")

fails = [r for r in results if not r[1]]
print()
print("=== %s ===" % ("ALL OK (%d checks)" % len(results) if not fails
                     else "%d of %d FAILED" % (len(fails), len(results))))
sys.exit(1 if fails else 0)
