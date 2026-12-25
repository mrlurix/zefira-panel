"""
Zefira reseller bot (Python) - sell VPN accounts over Telegram.

Setup:
    pip install -r requirements.txt
    set TELEGRAM_BOT_TOKEN=...      (from @BotFather)
    set ZEFIRA_URL=https://panel.example.com
    set ZEFIRA_API_TOKEN=zfp_...    (Panel -> Developer API -> API Tokens -> Create with scope "bot")
    set TG_PROVIDER_TOKEN=...       (from @BotFather, for paid Stars plans)
    python bot.py

Flow: /buy -> pick a plan ->
  * telegram_stars: the bot sends a Stars invoice (TG_PROVIDER_TOKEN), and
    after Telegram approves the pre-checkout, creates the VPN user and
    delivers the subscription link;
  * tetrapay: the PANEL bills the plan through its TetraPay gateway
    (dashboard: dash.tetra98.com) and hands the bot a bot_payment_url; the
    bot only opens that page. The gateway's signed webhook (or the panel's
    verify call) confirms the payment - fulfillment happens exactly once,
    panel-side, and never on "the invoice was created".

The panel owns the shop: gateway, plans, prices and every bot text are read
from GET /api/telegram/shop on each use, so the operator edits them in the
panel without touching this file. The bot holds NO gateway credentials: it
authenticates to the panel with its bot-scoped API token and the panel does
the billing.

Security: use a "bot"-scoped token (least privilege: can list/create users,
read the shop, create TetraPay orders, read their status). A "full" token
works but can delete users, restore backups, and manage settings: never ship
it in a bot.
"""
import logging
import os
import re

import requests
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, LabeledPrice, PreCheckoutQuery, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    PreCheckoutQueryHandler,
)

def _missing_env(name: str) -> str:
    raise SystemExit(f"Set {name} first (see README.md).")


TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN") or _missing_env("TELEGRAM_BOT_TOKEN")
PANEL = (os.environ.get("ZEFIRA_URL") or _missing_env("ZEFIRA_URL")).rstrip("/")
ZEFIRA_TOKEN = os.environ.get("ZEFIRA_API_TOKEN") or _missing_env("ZEFIRA_API_TOKEN")
if not PANEL.startswith(("http://", "https://")):
    raise SystemExit("ZEFIRA_URL must start with http:// or https://")
# Every request carries ZEFIRA_API_TOKEN in the Authorization header, and every
# created customer's subscription token goes back over the same link. Over
# plain http both are readable by anyone on the path, forever, because the token
# does not expire on its own. Refuse by default; an operator who really is on
# http (a LAN, a tunnel) has to say so.
if PANEL.startswith("http://") and not os.environ.get("ZEFIRA_ALLOW_HTTP"):
    raise SystemExit(
        "ZEFIRA_URL is http://, which would send your API token and every "
        "customer's subscription link in cleartext. Use https://, or set "
        "ZEFIRA_ALLOW_HTTP=1 only if this really is a trusted private network."
    )
SUB_BASE = os.environ.get("ZEFIRA_SUB_BASE", PANEL + "/sub").rstrip("/")
HEADERS = {"Authorization": f"Bearer {ZEFIRA_TOKEN}", "Content-Type": "application/json"}
PROVIDER_TOKEN = os.environ.get("TG_PROVIDER_TOKEN", "")
# Startup gateway hint only: the panel's live answer always wins.
GATEWAY = os.environ.get("TG_PAY_GATEWAY") or "telegram_stars"
# Fallback plan list for the moment the panel is unreachable (keep the shop
# browsable); the panel's catalogue replaces it whenever it answers.
PLANS = [
    ("10GB / 30 days", 10, 30, 30, 0),  # label, volume_gb, days, price in Stars, price_rial
    ("30GB / 30 days", 30, 30, 90, 0),
    ("50GB / 90 days", 50, 90, 150, 0),
]
PROTOS = ["vless"]

# Operator-edited texts (panel: Telegram Management Center -> Bot Messages),
# with the shipped defaults filled in until the panel answers.
MESSAGES = {
    "start": "Welcome to Zefira VPN shop!\nUse /buy to get an account, /my to see yours.",
    "shop": "Pick a plan:",
    "howto": "Order sent — waiting for the payment.",
    "success": "Payment received!\n\nSubscription (tap to copy):\n{link}\n\nPaste it into v2rayNG / Streisand / Clash.",
    "failed": "Payment not confirmed. Nothing was charged twice — try /buy again or contact support.",
    "support": "Need help? Contact the shop owner.",
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("zefira-bot")


def api(method: str, path: str, body: dict | None = None) -> tuple:
    try:
        r = requests.request(method, PANEL + path, headers=HEADERS,
                             json=body, timeout=15)
    except requests.RequestException as exc:
        return 0, {"detail": f"panel unreachable: {exc}"}
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"detail": r.text[:200]}


def _norm_plans(raw_plans) -> list:
    out = []
    for p in raw_plans or []:
        if isinstance(p, dict):
            out.append((
                str(p.get("label") or ""),
                float(p.get("volume_gb") or 0),
                int(p.get("days") or 0),
                int(p.get("price") or 0),
                int(p.get("price_rial") or 0),
            ))
        elif isinstance(p, (list, tuple)) and len(p) >= 4:
            out.append((str(p[0] or ""), float(p[1] or 0), int(p[2] or 0), int(p[3] or 0),
                        int(p[4]) if len(p) > 4 else 0))
    return [p for p in out if p[0]]


def _norm_messages(raw) -> dict:
    out = dict(MESSAGES)
    if isinstance(raw, dict):
        for key in out:
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                out[key] = val
    return out


async def _fetch_shop() -> tuple:
    """The panel owns the shop: which gateway bills /buy, which plans it
    offers and which texts it shows. The operator edits all three from the
    panel's Telegram section; a stale/unreachable panel falls back to the
    startup defaults."""
    gateway, plans, messages = GATEWAY, _norm_plans(PLANS), dict(MESSAGES)
    st, data = api("GET", "/api/telegram/shop")
    if st == 200 and isinstance(data, dict):
        gateway = data.get("gateway") or gateway
        panel_plans = _norm_plans(data.get("plans"))
        if panel_plans:
            plans = panel_plans
        messages = _norm_messages(data.get("messages"))
    return gateway, plans, messages


def uname(tg_id: int) -> str:
    return f"tg{tg_id}"


# Subscription links are bearer credentials. If this bot is added to a group,
# /buy and /my would post the customer's token where every member (and every
# forwarded message) can read it, so the shop is private-chat only.
PRIVATE_ONLY = (
    "For your privacy this shop only works in a private chat with me — "
    "open a DM with this bot and try again."
)


async def _require_private(update: Update) -> bool:
    chat = update.effective_chat
    if chat is not None and chat.type == "private":
        return True
    if chat is not None:
        try:
            await chat.send_message(PRIVATE_ONLY)
        except Exception:
            pass
    return False


def md(text) -> str:
    # Telegram legacy-Markdown: usernames/URLs may contain _ * ` [ ] etc.
    # Unescaped, the API rejects the whole message (400). Escape everything
    # we interpolate; static template text has no specials.
    return re.sub(r"([_*\[\]()~`>#+\-=|{}.!])", r"\\\1", str(text))


async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _require_private(update):
        return
    _g, _p, messages = await _fetch_shop()
    await update.message.reply_text(messages["start"])


async def buy(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _require_private(update):
        return
    gateway, plans, messages = await _fetch_shop()
    kb = [
        [InlineKeyboardButton(label, callback_data=f"buy:{i}")]
        for i, (label, _, _, _, _) in enumerate(plans)
    ]
    await update.message.reply_text(messages["shop"], reply_markup=InlineKeyboardMarkup(kb))


def panel_msg(st: int) -> str:
    """Actionable per-status message; the owner gets the detail in logs."""
    if st == 0:
        return "Panel unreachable — try again in a minute."
    if st in (401, 403):
        return "Shop unavailable (bot credentials rejected) — tell the shop owner."
    if st == 413:
        return "No capacity right now — please try again later."
    if st == 429:
        return "Too many attempts — please wait a minute and retry."
    return "Panel error, try later."


async def my(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _require_private(update):
        return
    st, data = api("GET", f"/api/users?q={uname(update.effective_user.id)}")
    if st != 200:
        await update.message.reply_text(panel_msg(st))
        return
    mine = [u for u in data.get("items", []) if u.get("username") == uname(update.effective_user.id)]
    if not mine:
        await update.message.reply_text("No account yet. Use /buy.")
        return
    u = mine[0]
    # .get() with fallbacks: a future panel schema change must not 500 here.
    await update.message.reply_text(
        f"Your account: {md(u.get('username'))}\n"
        f"Volume: {md(u.get('used_gb', 0))} / {md(u.get('volume_gb', 0))} GB\n"
        f"Expires: {md(u.get('expires_at') or '?')}\n\n"
        f"Subscription:\n`{md(SUB_BASE)}/{md(u.get('token', ''))}`",
        parse_mode="Markdown")


async def on_buy(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    chat = update.effective_chat
    if chat is None or chat.type != "private":
        # Never create an account (or reveal a link) from a group chat.
        await q.answer(text=PRIVATE_ONLY, show_alert=True)
        return
    await q.answer()
    # A callback can arrive with no message to reply to (an inline-mode callback,
    # or one whose message was deleted). Every path below replies through
    # q.message, so resolve the target once and bail out here rather than
    # raising AttributeError somewhere further down.
    reply_to = q.message
    if reply_to is None:
        return
    gateway, plans, messages = await _fetch_shop()
    try:
        idx = int(q.data.split(":", 1)[1])
        # `q.data` is attacker-controllable: anyone who can press a crafted
        # inline button sends whatever string they like. `PLANS[-1]` is a VALID
        # index - it silently returns the LAST plan - so the existing
        # IndexError guard never fired for a negative index and a crafted
        # callback bought a different plan than the one displayed.
        if not 0 <= idx < len(plans):
            raise IndexError(idx)
        label, vol, days, stars, price_rial = plans[idx]
    except (IndexError, ValueError):
        # Stale inline button (bot restarted with a different plan list):
        # answer instead of leaving the spinner hanging forever.
        await reply_to.reply_text("Plan list changed — send /buy again.")
        return
    if gateway == "telegram_stars":
        if not PROVIDER_TOKEN:
            await reply_to.reply_text(
                "Payments are not configured for this shop (set TG_PROVIDER_TOKEN from @BotFather). Tell the shop owner."
            )
            return
        await ctx.bot.send_invoice(
            chat_id=reply_to.chat.id,
            title=f"Zefira VPN - {label}",
            description=f"{vol} GB for {days} days",
            payload=f"buy:{idx}",
            provider_token=PROVIDER_TOKEN,
            currency="XTR",
            prices=[LabeledPrice(label=label, amount=stars)],
        )
        await reply_to.reply_text(messages["howto"])
    elif gateway == "tetrapay":
        ok = await _pay_tetrapay(ctx, reply_to, idx, messages)
        if not ok:
            return
    else:
        await reply_to.reply_text("Payments are not configured for this shop. Tell the shop owner.")
        return
    # Hide the buttons so a second tap cannot start a second order.
    try:
        await q.edit_message_reply_markup(reply_markup=InlineKeyboardMarkup([]))
    except Exception:
        pass


async def _deliver_paid_purchase(ctx, from_user_id: int, label: str, vol, days, messages=None) -> bool:
    """After a Stars payment clears, create the customer with the chosen plan
    and deliver the subscription link. (TetraPay deliveries are sent BY THE
    PANEL when its signed webhook or verify call confirms the payment - the
    bot never delivers on its own invoice.)"""
    messages = messages or MESSAGES
    st, data = api("POST", "/api/users", {
        "username": uname(from_user_id),
        "protocols": PROTOS,
        "volume_gb": vol,
        "days": days,
        "note": f"telegram:{from_user_id}",
    })
    if st == 409:
        await ctx.bot.send_message(chat_id=from_user_id, text="You already have an account. Use /my.")
        return True
    if st != 200 or not data.get("token"):
        log.warning("create failed %s %s", st, data)
        await ctx.bot.send_message(chat_id=from_user_id, text=messages.get("failed") or panel_msg(st))
        return False
    link = f"{SUB_BASE}/{data['token']}"
    await ctx.bot.send_message(
        chat_id=from_user_id,
        text=(messages.get("success") or "Payment received!\n\n{link}").replace("{link}", link),
    )
    return True


async def _pay_tetrapay(ctx, reply_to, idx: int, messages: dict) -> bool:
    """Start one TetraPay order through the panel and hand the buyer the
    gateway's bot_payment_url. The bot holds no gateway credentials and does
    NOT deliver here: the panel fulfills after its verified `paid` (webhook
    or verify). A check button lets the buyer pull the order's status."""
    st, data = api("POST", "/api/telegram/shop/order", {
        "plan_idx": idx,
        "chat_id": str(reply_to.chat.id),
    })
    if st != 200 or not isinstance(data, dict) or not data.get("order_id"):
        log.warning("tetrapay order failed: %s %s", st, data)
        await reply_to.reply_text(
            messages.get("failed") if st in (400, 422, 502) else panel_msg(st))
        return False
    url = data.get("bot_payment_url") or data.get("payment_url") or ""
    kb = []
    if url:
        kb.append([InlineKeyboardButton("Pay with TetraPay 💳", url=url)])
    kb.append([InlineKeyboardButton("Check payment ✓", callback_data=f"tchk:{data['order_id']}")])
    await reply_to.reply_text(messages["howto"], reply_markup=InlineKeyboardMarkup(kb))
    return True


async def on_check(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    """The buyer pressed 'Check payment': report the order's truthful state.
    The panel sends the link itself when a payment confirms; if that message
    was ever lost, a delivered order hands the link out again here (the same
    link, so a repeat tap can never deliver twice)."""
    q = update.callback_query
    if update.effective_chat is None or update.effective_chat.type != "private":
        await q.answer(text=PRIVATE_ONLY, show_alert=True)
        return
    await q.answer()
    order_id = q.data.split(":", 1)[1]
    st, data = api("GET", f"/api/telegram/shop/order/{order_id}")
    if st != 200 or not isinstance(data, dict):
        await update.effective_chat.send_message(panel_msg(st))
        return
    order = data.get("order") or {}
    status = str(order.get("status") or "unknown")
    if status == "delivered":
        sub = str(data.get("sub_token") or "")
        if sub:
            _g, _p, messages = await _fetch_shop()
            link = f"{SUB_BASE}/{sub}"
            await update.effective_chat.send_message(
                (messages.get("success") or "Payment received!\n\n{link}").replace("{link}", link))
        else:
            await update.effective_chat.send_message(
                "Payment confirmed ✓ — the subscription link was sent to you here.")
    elif status == "paid":
        await update.effective_chat.send_message(
            "Payment confirmed ✓ — preparing your account, one moment.")
    elif status == "pending":
        await update.effective_chat.send_message(
            "Payment is being processed (card payments are reviewed) — try again shortly.")
    elif status == "expired":
        await update.effective_chat.send_message(
            "That payment link expired — send /buy to start again.")
    else:
        await update.effective_chat.send_message(
            "Not paid yet — open the payment link and finish the payment.")


async def on_pre_checkout(update: PreCheckoutQuery, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    q = update
    gateway, plans, messages = await _fetch_shop()
    try:
        idx = int(q.invoice_payload.split(":", 1)[1])
        if not 0 <= idx < len(plans):
            raise IndexError(idx)
    except (IndexError, ValueError):
        await q.answer(ok=False, error_message="Plan changed — start the purchase again.")
        return
    label, vol, days, _stars, _rial = plans[idx]
    # Approve the charge, then hand the freshly paid plan to the customer.
    await q.answer(ok=True)
    if not await _deliver_paid_purchase(ctx, q.from_user.id, label, vol, days, messages):
        return


def main() -> None:
    app = Application.builder().token(TG_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("buy", buy))
    app.add_handler(CommandHandler("my", my))
    app.add_handler(CallbackQueryHandler(on_buy, pattern=r"^buy:"))
    app.add_handler(CallbackQueryHandler(on_check, pattern=r"^tchk:"))
    app.add_handler(PreCheckoutQueryHandler(on_pre_checkout))
    log.info("bot polling...")
    app.run_polling()


if __name__ == "__main__":
    main()
