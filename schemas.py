import re
from typing import List, Literal, Optional

from pydantic import (BaseModel, ConfigDict, Field, StrictBool, StrictInt,
                       field_validator, model_validator)

from protocols import normalize_hop_ports, normalize_short_ids

USERNAME_RE = r"^[a-zA-Z0-9_]{3,32}\z"


def _reject_bool_str(v):
    """Accept int/float numbers only: reject bool (subclass of int) and
    numeric strings (\"30\", \"0x10\", \"1e3\") that lax coercion would
    otherwise silently accept. Lets int 30 through for float fields."""
    if isinstance(v, bool) or isinstance(v, str):
        raise ValueError("must be a number")
    return v
Protocol = Literal[
    "vless", "reality", "vmess", "trojan", "ss", "hysteria2", "wireguard", "openvpn",
    "l2tp", "cisco", "socks5",
]
# Inbounds only exist for relay-style protocols with per-port endpoints.
# Single-endpoint protocols (WireGuard/OpenVPN/L2TP/Cisco/SOCKS5) are
# served from global server settings and reject inbound assignment.
InboundProtocol = Literal[
    "vless", "reality", "vmess", "trojan", "ss", "hysteria2",
]
# DNS-label based host patterns. The old "[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?"
# accepted empty labels, so "a..b" / "www..com" were saved and then emitted
# as dead hosts/SNIs in every generated link.
_DNS_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
HOST_RE = rf"^(?:{_DNS_LABEL}(?:\.{_DNS_LABEL})*)?\z"
HOST_CORE = rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*"
# Unanchored single hostname (for per-entry validation, e.g. the SNI list).
HOST_ONE = rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*"
# SNI is a comma/space separated host list (REALITY rotates through it).
SNI_RE = r"^(?:[a-zA-Z0-9.,\- ]*[a-zA-Z0-9])?\z"


class LoginIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class UserCreateIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(pattern=USERNAME_RE)
    # A template fills every plan field, so they become optional when one is
    # given: the panel's "create from template" button posts the template id,
    # and an integrator posting {template_id} alone got a 422 for protocols.
    template_id: Optional[int] = Field(default=None, ge=1, le=2**31 - 1)
    protocols: Optional[List[Protocol]] = Field(default=None, min_length=1, max_length=11)
    note: str = Field(default="", max_length=200)
    volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)
    days: Optional[StrictInt] = Field(default=None, ge=1, le=3650)
    start_on_first_use: Optional[bool] = None
    device_limit: Optional[StrictInt] = Field(default=None, ge=1, le=1000)
    # TASK 001-D: create the customer directly into a group. The group's
    # DEFAULTS fill in any plan field the caller left out, and its
    # allowed_protocols constrain what the caller may ask for.
    group_id: Optional[StrictInt] = Field(default=None, ge=1, le=2**31 - 1)
    # TASK 001-F: optional per-user periodic quota at create time.
    quota_period: Optional[str] = Field(
        default=None, pattern=r"^(daily|weekly|monthly|custom)\z")
    quota_period_days: Optional[StrictInt] = Field(default=None, ge=1, le=365)
    quota_period_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)

    @model_validator(mode="after")
    def _quota_fields(self):
        if self.quota_period == "custom" and self.quota_period_days is None:
            raise ValueError("quota_period=custom requires quota_period_days")
        if self.quota_period and self.quota_period_volume_gb is None:
            raise ValueError("quota_period requires quota_period_volume_gb")
        return self

    @model_validator(mode="after")
    def _template_or_fields(self):
        if self.template_id is None and self.group_id is None:
            missing = [n for n in ("protocols", "volume_gb", "days")
                       if getattr(self, n) is None]
            if missing:
                raise ValueError(
                    "missing required field(s): " + ", ".join(missing)
                    + " (or pass template_id / group_id)"
                )
        return self

    @field_validator("volume_gb", mode="before")
    @classmethod
    def _num_volume(cls, v):
        return _reject_bool_str(v)

    @field_validator("note", mode="before")
    @classmethod
    def _strip_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v


class UserPatchIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    is_active: Optional[bool] = None
    extend_days: Optional[StrictInt] = Field(default=None, ge=1, le=3650)
    # `days` is the create-time name; a renewal bot that reuses its create
    # payload would otherwise get a silent no-op.
    days: Optional[StrictInt] = Field(default=None, ge=1, le=3650)
    add_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)
    add_used_gb: Optional[float] = Field(default=None, ge=-1000000, le=1000000)
    set_note: Optional[str] = Field(default=None, max_length=200)
    set_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)
    set_expires_at: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}\z")
    set_device_limit: Optional[StrictInt] = Field(default=None, ge=-1, le=1000)
    reset_used: bool = False
    # Absolute aliases. PATCH is "set this field", so the plain field names are
    # what an integrator reaches for first - and until now they were silently
    # dropped (200 with no effect), which for `used_gb` means a bot that thinks
    # it capped a customer leaves them uncapped. Equivalent to the set_*
    # variants; sending both forms of the same field is a 422.
    used_gb: Optional[float] = Field(default=None, ge=0, le=1000000)
    volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)
    expires_at: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}\z")
    note: Optional[str] = Field(default=None, max_length=200)
    device_limit: Optional[StrictInt] = Field(default=None, ge=-1, le=1000)
    # TASK 001-D: group assignment. `group_id` moves the customer into a
    # group; `clear_group` takes it out (a bare group_id: null cannot be
    # distinguished from "absent" here, so the explicit flag does that).
    group_id: Optional[StrictInt] = Field(default=None, ge=1, le=2**31 - 1)
    clear_group: bool = False
    # TASK 001-F: per-user periodic quota. quota_period "" (or "none")
    # disables; clear handled via set_quota_period pattern.
    set_quota_period: Optional[str] = Field(
        default=None, pattern=r"^(daily|weekly|monthly|custom|none)\z")
    set_quota_period_days: Optional[StrictInt] = Field(default=None, ge=1, le=365)
    set_quota_period_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)

    @field_validator("group_id", mode="before")
    @classmethod
    def _num_group(cls, v):
        return _reject_bool_str(v) if v is not None else v

    @field_validator(
        "add_volume_gb", "add_used_gb", "set_volume_gb", "used_gb", "volume_gb", mode="before"
    )
    @classmethod
    def _num_patch(cls, v):
        return _reject_bool_str(v) if v is not None else v

    @field_validator("set_note", "note", mode="before")
    @classmethod
    def _strip_set_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v

    @model_validator(mode="after")
    def _no_duplicate_intent(self):
        # Intent groups, not pairs. The previous version listed
        # (absolute, prefixed) pairs and only fired when the ABSOLUTE field was
        # present, so {"add_volume_gb": 5, "set_volume_gb": 50} passed
        # validation with a 200 and the handler then applied the top-up and
        # overwrote it with the set - the audit logged "vol+5, vol=50" while
        # only 50 survived. Same for {"add_used_gb": 1, "reset_used": true}
        # (the +1 discarded, the row zeroed) and {"extend_days": 30,
        # "set_expires_at": ...} (the extension silently overwritten).
        # Any two members of one group is a 422, whichever two they are.
        groups = (
            ("volume_gb", "set_volume_gb", "add_volume_gb"),
            ("used_gb", "add_used_gb"),
            ("expires_at", "set_expires_at", "extend_days", "days"),
            ("note", "set_note"),
            ("device_limit", "set_device_limit"),
            ("days", "extend_days"),
        )
        # clear_group is a bool flag (False is a real answer, like
        # reset_used), so it cannot join the None-count above.
        if self.clear_group and self.group_id is not None:
            dupes.append("group_id")
        dupes = [
            g[0]
            for g in groups
            if sum(1 for f in g if getattr(self, f) is not None) >= 2
        ]
        # reset_used is a flag, not a value: `False` is a real answer, so it
        # cannot join the None-count above. Combined with either used-field it
        # zeroes what the other just set - same silent drop, same 422.
        if self.reset_used and (
            self.used_gb is not None or self.add_used_gb is not None
        ):
            dupes.append("used_gb")
        if dupes:
            raise ValueError(
                "send either the absolute field or its add/set variant, not both: "
                + ", ".join(sorted(set(dupes)))
            )
        return self

    def touches_anything(self) -> bool:
        """False when nothing in the request maps to a real operation.

        A patch made only of unknown keys used to return 200 and change
        nothing, so a caller (or a typo) could believe a quota was applied.
        """
        return any(
            getattr(self, f) is not None
            for f in (
                "is_active", "extend_days", "days", "add_volume_gb", "add_used_gb",
                "set_note", "set_volume_gb", "set_expires_at", "set_device_limit",
                "used_gb", "volume_gb", "expires_at", "note", "device_limit",
                "group_id", "set_quota_period", "set_quota_period_volume_gb",
            )
        ) or self.reset_used or self.clear_group


class UserResetIn(BaseModel):
    """Developer reset: one call zeroes usage and/or rotates token+secrets.

    At least one flag must be true, otherwise there is nothing to do (400).
    Bots use it for renew/top-up flows without juggling two endpoints.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    reset_usage: bool = True
    reset_token: bool = False


class TelegramSettingsIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    bot_token: str = Field(default="", max_length=120, pattern=r"^(?:|\d+:[A-Za-z0-9_-]{1,100})\z")
    chat_id: str = Field(default="", max_length=40, pattern=r"^(?:|@?[a-zA-Z0-9_]{4,64}|[-0-9]{3,25})\z")
    # Which payment gateway the reseller shop bills through: telegram_stars
    # (Telegram Stars via TG_PROVIDER_TOKEN) or tetrapay (the third-party
    # payment gateway). None means "not sent" - the live form always sends a
    # value and the field default keeps a bare PUT honest.
    gateway: Optional[str] = Field(default=None, max_length=40, pattern=r"^(?:telegram_stars|tetrapay)\z")


class TelegramShopIn(BaseModel):
    """The reseller shop's own configuration the panel owns and the seller
    bot reads: which payment gateway bills /buy, which plans it offers and
    which texts it shows. None on every field means "not sent", so a partial
    PUT (the shape the plan editor sends) cannot wipe the rest."""

    model_config = ConfigDict(str_strip_whitespace=True)

    gateway: Optional[str] = Field(default=None, max_length=40, pattern=r"^(?:telegram_stars|tetrapay)\z")
    plans: Optional[list] = Field(default=None)
    # Operator-edited bot texts, keyed: start, shop, howto, success, failed,
    # support. Only the keys present are written; unknown keys are ignored
    # (the endpoint validates this again before storing).
    messages: Optional[dict] = Field(default=None)


class TelegramCredentialsIn(BaseModel):
    """Write-only Telegram shop credentials. Every field is optional and
    omitted = keep current, "" = clear. Nothing here is ever returned: the
    GET shape only reports `has_*` booleans. The TetraPay API key and the
    Stars provider token are DIFFERENT credentials for DIFFERENT gateways and
    never overwrite each other."""

    model_config = ConfigDict(str_strip_whitespace=True)

    # Telegram Stars provider token from @BotFather (Payments 2.0). Characters
    # are unrestricted (BotFather mints opaque tokens), only length is capped.
    provider_token: Optional[str] = Field(default=None, max_length=200)
    # The seller bot's own token (a second bot dedicated to the shop).
    shop_bot_token: Optional[str] = Field(default=None, max_length=120)
    # Where the seller bot finds the panel (https, no trailing path needed).
    shop_panel_url: Optional[str] = Field(default=None, max_length=300)
    # A bot-scoped panel API token the seller bot authenticates with.
    shop_api_token: Optional[str] = Field(default=None, max_length=200)
    # TetraPay merchant API key (dashboard: dash.tetra98.com).
    tetrapay_token: Optional[str] = Field(default=None, max_length=200)
    # TetraPay webhook signing key - the one whose HMAC signs webhooks.
    tetrapay_webhook_key: Optional[str] = Field(default=None, max_length=200)
    # The https callback base TetraPay requires at link creation (must be on
    # the domain registered with the gateway, or its Telegram-bot address).
    tetrapay_callback: Optional[str] = Field(default=None, max_length=2000)
    # "1" or "0": use api.sandbox.tetra98.com instead of the live API.
    tetrapay_sandbox: Optional[str] = Field(default=None, max_length=1, pattern=r"^[01]?\z")
    # Base-url override for tests/self-hosted gateways; empty = the official one.
    tetrapay_api: Optional[str] = Field(default=None, max_length=300)


class TelegramOrderIn(BaseModel):
    """The seller bot asks the panel to bill one plan through TetraPay."""

    model_config = ConfigDict(str_strip_whitespace=True)

    plan_idx: int = Field(ge=0, le=99)
    # The buyer's Telegram chat id - the fulfillment message goes back there.
    chat_id: str = Field(max_length=32, pattern=r"^[-0-9]{3,32}\z")


class TelegramRemoteIn(BaseModel):
    """Remote bot deployment configuration. The SSH private key is NEVER sent
    here or stored - only the PATH of a key file on the panel's own machine;
    the password is never accepted at all (key authentication only)."""

    model_config = ConfigDict(str_strip_whitespace=True)

    mode: Optional[str] = Field(default=None, max_length=10, pattern=r"^(?:local|remote)\z")
    host: Optional[str] = Field(default=None, max_length=253, pattern=r"^(?:|[A-Za-z0-9._-]{1,253})\z")
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    user: Optional[str] = Field(default=None, max_length=32, pattern=r"^(?:|[a-z_][a-z0-9_-]{0,31})\z")
    # Path to a private key file ON THE PANEL SERVER. Must be absolute and
    # look like a path; existence is checked at action time.
    key_path: Optional[str] = Field(default=None, max_length=300)
    # Where the bot lives on the remote server (absolute path).
    bot_dir: Optional[str] = Field(default=None, max_length=300)


class TelegramRemoteActionIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    action: str = Field(pattern=r"^(?:install|update|start|stop|restart|status|logs|uninstall)\z")


class TelegramTestIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    message: str = Field(default="Zefira test notification \u2713", max_length=200)


class ChangePasswordIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    current_password: str = Field(min_length=8, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class AdminCreateIn(BaseModel):
    """TASK 001-B: a new admin account. role is REQUIRED and must be one of
    the fixed rbac.ROLES — a role string from the request is never accepted
    unvalidated (it would be a privilege-escalation primitive)."""
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(pattern=USERNAME_RE)
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(pattern=r"^(owner|admin|reseller|support|viewer)\z")
    # TASK 001-C: reseller allocation limits. Optional, stored only for a
    # reseller role; NULL (omitted) = unlimited. The owner sets them — a
    # reseller can never raise its own limits.
    max_users: Optional[StrictInt] = Field(default=None, ge=0, le=100000)
    max_total_volume_gb: Optional[float] = Field(default=None, ge=0, le=1000000)

    @field_validator("password", mode="before")
    @classmethod
    def _strong(cls, v):
        if isinstance(v, str) and not (len(v) >= 10 and re.search(r"[A-Za-z]", v)
                                       and re.search(r"\d", v) and not re.search(r"\s", v)):
            raise ValueError(
                "password must be at least 10 characters and contain letters AND digits (no spaces)")
        return v


class AdminPatchIn(BaseModel):
    """Enable/disable an admin or change its role. Passwords never flow here."""
    model_config = ConfigDict(str_strip_whitespace=True)

    role: Optional[str] = Field(default=None, pattern=r"^(owner|admin|reseller|support|viewer)\z")
    # StrictBool: a real JSON true/false only — strings ("true") and 0/1 are
    # rejected, unlike the permissive plain bool annotation.
    is_active: Optional[StrictBool] = None
    # TASK 001-C: reseller allocation limits (NULL = unlimited).
    max_users: Optional[StrictInt] = Field(default=None, ge=0, le=100000)
    max_total_volume_gb: Optional[float] = Field(default=None, ge=0, le=1000000)


class AdminSetPasswordIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password", mode="before")
    @classmethod
    def _strong(cls, v):
        if isinstance(v, str) and not (len(v) >= 10 and re.search(r"[A-Za-z]", v)
                                       and re.search(r"\d", v) and not re.search(r"\s", v)):
            raise ValueError(
                "password must be at least 10 characters and contain letters AND digits (no spaces)")
        return v


# ---- TASK 001-D: user groups ----------------------------------------------

class GroupCreateIn(BaseModel):
    """A group is a bucket of customers plus REUSABLE DEFAULTS. The name is
    required; every other field is optional (an empty group is just a
    label). Policies never retroactively rewrite the customers already in
    the group."""
    model_config = ConfigDict(str_strip_whitespace=True)

    name: Optional[str] = Field(default=None, min_length=3, max_length=40,
                                pattern=r"^[a-zA-Z0-9 _\-]+\z")
    note: str = Field(default="", max_length=200)
    default_protocols: Optional[List[Protocol]] = Field(default=None,
                                                        min_length=1, max_length=11)
    allowed_protocols: Optional[List[Protocol]] = Field(default=None,
                                                        min_length=1, max_length=11)
    default_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)
    default_days: Optional[StrictInt] = Field(default=None, ge=1, le=3650)
    default_device_limit: Optional[StrictInt] = Field(default=None, ge=1, le=1000)
    allowed_node_ids: Optional[List[StrictInt]] = Field(default=None,
                                                        max_length=100)
    # TASK 001-F: group default periodic quota.
    quota_period: Optional[str] = Field(default=None,
                                        pattern=r"^(daily|weekly|monthly|custom|)\z")
    quota_period_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)

    @field_validator("default_volume_gb", mode="before")
    @classmethod
    def _num_volume(cls, v):
        return _reject_bool_str(v) if v is not None else v

    @field_validator("note", mode="before")
    @classmethod
    def _strip_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v

    @field_validator("name", mode="after")
    @classmethod
    def _min_name(cls, v):
        # The pattern allows 1 char, but a group name that short is a typo
        # magnet; mirror the panel's own 3-char username floor.
        if v is not None and len(v) < 3:
            raise ValueError("group name must be at least 3 characters")
        return v


class GroupPatchIn(GroupCreateIn):
    """PATCH semantics: every field optional, absent = unchanged. The
    name keeps its uniqueness check in the endpoint."""
    pass


HEX_COLOR_RE = r"^(?:|#[0-9a-fA-F]{6})\z"
BRAND_RE = r"^(?:|[a-zA-Z0-9 _-]{1,24})\z"


class AppearanceIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    theme_accent: str = Field(default="", max_length=7, pattern=HEX_COLOR_RE)
    theme_bg: str = Field(default="", max_length=7, pattern=HEX_COLOR_RE)
    theme_card: str = Field(default="", max_length=7, pattern=HEX_COLOR_RE)
    theme_text: str = Field(default="", max_length=7, pattern=HEX_COLOR_RE)
    theme_muted: str = Field(default="", max_length=7, pattern=HEX_COLOR_RE)
    brand_name: str = Field(default="", max_length=24, pattern=BRAND_RE)
    dash_note: str = Field(default="", max_length=300)
    menu_layout: str = Field(default="", max_length=2000)
    dash_layout: str = Field(default="", max_length=2000)

    @field_validator("menu_layout", "dash_layout", mode="before")
    @classmethod
    def _accept_a_layout_object(cls, v):
        """Accept the layout as an OBJECT as well as as a JSON string.

        GET /api/appearance returns these two already PARSED, because the
        stored setting is a JSON string and the server hands the caller the
        object. PUT wants a string. So the obvious client - GET the
        appearance, change one field, PUT it back - is answered 422
        "Input should be a valid string", and the only way to write a layout
        is to know to re-stringify it first. Measured: that round trip failed
        with 422, and the front end avoids it only because it stringifies the
        layout itself.

        A list is accepted here and turned back into the string the setting
        stores, so the round trip works for a third-party client too.
        """
        if isinstance(v, (list, dict)):
            import json as _json
            return _json.dumps(v, separators=(",", ":"))
        return v

    @field_validator("dash_note", mode="before")
    @classmethod
    def _strip_dash_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v


AI_PROVIDERS = ("groq", "openai", "anthropic", "gemini")
AI_URL_RE = r"^(?:|https?://[^/\s]+(:[0-9]{1,5})?(/.*)?)\z"
AI_MODEL_RE = r"^[A-Za-z0-9_.\-/:]{1,100}\z"


class AiMsgIn(BaseModel):
    role: Literal["user", "assistant"]
    # 4000 to match the server's own reply cap: a long assistant reply
    # stored in history must not 422 the next turn.
    content: str = Field(min_length=1, max_length=4000)


class AiChatIn(BaseModel):
    messages: List[AiMsgIn] = Field(min_length=1, max_length=12)


class AiSettingsIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    enabled: bool = False
    provider: Literal["groq", "openai", "anthropic", "gemini"] = "groq"
    base_url: str = Field(default="", max_length=300, pattern=AI_URL_RE)
    model: str = Field(default="", max_length=100, pattern=r"^(?:|[A-Za-z0-9_.\-/:]{1,100})\z")
    api_key: str = Field(default="", max_length=500)
    extra: str = Field(default="", max_length=500)

    @field_validator("extra", mode="before")
    @classmethod
    def _strip_extra(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v

    @field_validator("base_url", mode="after")
    @classmethod
    def _reject_url_userinfo(cls, v):
        # SSRF hardening at the schema layer: reject userinfo
        # (http://user:pass@host) which urllib would otherwise honor,
        # plus explicit cloud-metadata targets. Deeper checks
        # (DNS-resolved IP filtering, no-redirect fetch) live in main.py.
        if not v:
            return v
        try:
            from urllib.parse import urlparse as _up

            p = _up(v)
            if p.username or p.password or "@" in (p.netloc or ""):
                raise ValueError("userinfo not allowed in base URL")
            host = (p.hostname or "").lower()
            if host in (
                "metadata.google.internal", "metadata.google",
                "instance-data", "instance-data-compute",
            ):
                raise ValueError("metadata host blocked")
            if host in ("0.0.0.0", "::", "[::]"):
                raise ValueError("invalid host")
        except ValueError:
            raise
        except Exception:
            pass
        return v


class SettingsIn(BaseModel):
    # The four PORTS stay REQUIRED, on purpose, and that is not an oversight.
    # A body without them is refused with 422 rather than merged, and
    # settings_cards_test.py asserts it, because a partial body that was
    # accepted used to write the model's DEFAULTS over every field it did
    # not mention. Measured on the original code: a body with the four ports
    # and nothing else came back 200 and ERASED the WireGuard public key
    # (its default is "") and turned all three switches off.
    #
    # So the two halves together:
    #   - a body MISSING the ports -> 422, nothing changes. Unchanged.
    #   - a body WITH the ports but omitting the rest -> only the fields it
    #     names are written. That is the fix: every other field is Optional
    #     with default None, and None means "not sent, leave it alone".
    #
    # The panel's own form always posts all eighteen fields, so the front end
    # never sees the difference. Every other integration did. This is the
    # same patch semantics McpSettingsIn already uses, for the same reason.
    model_config = ConfigDict(str_strip_whitespace=True)

    domain: Optional[str] = Field(default=None, max_length=253, pattern=HOST_RE)
    sub_port: StrictInt = Field(ge=1, le=65535)
    hy2_port: StrictInt = Field(ge=1, le=65535)
    wg_port: StrictInt = Field(ge=1, le=65535)
    wg_pub: Optional[str] = Field(default=None, max_length=200)
    dns: Optional[str] = Field(default=None, max_length=100, pattern=HOST_RE)
    ovpn_port: StrictInt = Field(ge=1, le=65535)
    ovpn_proto: Optional[Literal["udp", "tcp"]] = None
    l2tp_port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    cisco_port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    socks5_port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    reality_port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    reality_sni: Optional[str] = Field(
        default=None,
        max_length=300,
    )

    @field_validator("reality_sni", mode="after")
    @classmethod
    def _check_sni(cls, v):
        # The SNI is a comma-separated host list that REALITY rotates through
        # (protocols.py splits on ","). A character-class regex accepted
        # "www..com" and "www yahoo.com" (empty DNS label / a space inside one
        # name), which then shipped as a dead server name in every REALITY
        # link. Validate each comma-separated entry.
        if v is None:
            return None          # not sent -> not touched
        cleaned = v.strip()
        if not cleaned:
            # Empty was accepted here, and an empty list made the link builder
            # substitute the CONNECT ADDRESS as the REALITY SNI - a servername
            # no REALITY deployment can verify, so every customer's link was
            # dead while the panel reported a healthy save. The field is not
            # optional in practice: the form always posts a list.
            raise ValueError("reality_sni must contain at least one hostname")
        seen = 0
        for part in cleaned.split(","):
            part = part.strip()
            if not part:
                continue
            if not re.fullmatch(HOST_ONE, part) or len(part) > 253:
                raise ValueError(f"invalid SNI hostname: {part[:40]!r}")
            seen += 1
        if not seen:
            raise ValueError("reality_sni must contain at least one hostname")
        return cleaned
    obfuscated_host: Optional[str] = Field(default=None, max_length=253, pattern=r"^(?:" + HOST_CORE + r")?\z")
    per_user_subdomain: Optional[bool] = None
    cdn_enabled: Optional[bool] = None
    cdn_sni: Optional[str] = Field(default=None, max_length=253, pattern=r"^(?:" + HOST_CORE + r")?\z")
    block_direct_ip: Optional[bool] = None

    # Transport hardening. Optional with None = "not sent", like every other
    # non-port field, so an old integration that knows nothing about these
    # settings keeps working and cannot erase them by omission.
    tls_fp: Optional[Literal[
        "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random",
    ]] = None
    hy2_obfs_password: Optional[str] = Field(default=None, max_length=128)
    hy2_hop_ports: Optional[str] = Field(default=None, max_length=512)
    hy2_hop_interval: Optional[StrictInt] = Field(default=None, ge=5, le=300)
    reality_sni_per_user: Optional[bool] = None

    # Anti-filter alignment with an EXISTING server. All optional with None =
    # "not sent", so old integrations keep working and cannot erase them.
    ws_path: Optional[str] = Field(default=None, max_length=200)
    ws_host: Optional[str] = Field(
        default=None, max_length=253, pattern=r"^(?:" + HOST_CORE + r")?\z"
    )
    reality_short_ids: Optional[str] = Field(default=None, max_length=200)
    hy2_hop_format: Optional[Literal["mport", "official"]] = None
    clash_failover: Optional[bool] = None
    clash_health_check_url: Optional[str] = Field(default=None, max_length=480)
    clash_failover_interval: Optional[StrictInt] = Field(default=None, ge=30, le=3600)

    @field_validator("hy2_obfs_password", mode="after")
    @classmethod
    def _check_obfs_password(cls, v):
        # Empty is the documented "off" value, so it must stay accepted.
        if v is None:
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise ValueError("hy2_obfs_password must not contain control characters")
        if v and len(v) < 4:
            raise ValueError("hy2_obfs_password must be at least 4 characters")
        return v

    @field_validator("hy2_hop_ports", mode="after")
    @classmethod
    def _check_hop_ports(cls, v):
        # `normalize_hop_ports` is the same function resolve_srv uses on rows
        # and backups, so the API cannot accept a range the generators would
        # later refuse (or vice versa).
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return ""
        normalized = normalize_hop_ports(cleaned)
        if not normalized:
            raise ValueError(
                "hy2_hop_ports must be comma-separated ports or ranges between 1 and 65535"
            )
        return normalized

    @field_validator("ws_path", mode="after")
    @classmethod
    def _check_ws_path(cls, v):
        # Empty means "use the historical /zefira". Anything else must be an
        # absolute path; a bare "zefira" would be emitted as a path without a
        # leading slash and every client would reject it.
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return ""
        if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,199}", cleaned):
            raise ValueError("ws_path must start with / and contain no spaces or query characters")
        return cleaned

    @field_validator("reality_short_ids", mode="after")
    @classmethod
    def _check_short_ids(cls, v):
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return ""
        normalized = normalize_short_ids(cleaned)
        if not normalized:
            raise ValueError(
                "reality_short_ids must be comma-separated even-length hex values of 2-16 characters"
            )
        return normalized

    @field_validator("clash_health_check_url", mode="after")
    @classmethod
    def _check_health_url(cls, v):
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return ""
        if not re.fullmatch(r"https?://[^\s@]{1,480}", cleaned, re.IGNORECASE):
            raise ValueError("clash_health_check_url must be an http(s) URL without credentials")
        return cleaned


class RealityPubIn(BaseModel):
    """Import the public half of an EXISTING server's REALITY keypair.

    The panel can generate its own pair, but an operator who already runs
    Xray only has the public key (and must not hand the panel the private
    one). Importing it makes the generated links match that server instead
    of replacing it.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    public_key: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}\z")

    @field_validator("public_key", mode="after")
    @classmethod
    def _check_public_key(cls, v):
        import base64 as _b64

        try:
            raw = _b64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
        except Exception as exc:
            raise ValueError("public_key must be base64url") from exc
        if len(raw) != 32:
            raise ValueError("public_key must decode to 32 bytes")
        return v


class SslIssueIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    domain: str = Field(min_length=3, max_length=253, pattern=HOST_RE)
    subdomain: str = Field(default="", max_length=253, pattern=r"^(?:" + HOST_CORE + r")?\z")
    email: str = Field(min_length=5, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+\z")


# Re-prompt contract for anything that hands out a durable credential.
# Defined before its first subclass (ApiTokenCreateIn) - Python needs
# the base to exist first.
class RestoreConfirmIn(BaseModel):
    password_confirm: str = Field(min_length=8, max_length=128)


class ApiTokenCreateIn(RestoreConfirmIn):
    # A token IS a credential, and a `full` one can mint another - so a stolen
    # token used to be self-perpetuating: the attacker called this endpoint
    # with nothing but the leaked token and got an equally powerful one. Every
    # other durable-credential operation in the panel (backup, restore, apply
    # an update, change the password) re-prompts for the admin password; this
    # now does too.
    name: str = Field(min_length=1, max_length=40, pattern=r"^[a-zA-Z0-9 _\-]+\z")
    scopes: Literal["full", "bot"] = "full"
    # 0 = no expiry, which has to be the operator's explicit choice. The
    # default is a bounded life: an integration token still present six
    # months later is indistinguishable from one that leaked.
    #
    # StrictInt, matching the other 27 numeric fields here. As a plain `int`
    # this was the laxest input in the file, and it laxpiness pointed the wrong
    # way: `false` was accepted and, because 0 means "no expiry" (main.py:2542
    # sets expires_at=None for 0), the weakest possible lifetime - a token that
    # NEVER expires - was reachable from a boolean. Measured before the fix:
    #     expires_in_days=false -> 200, expires_at=None
    #     expires_in_days=true  -> 200, expires_at=+1 day
    #     expires_in_days="180" -> 200, expires_at=+180 days
    # The sibling StrictInt `days` refuses all three with 422, so the operator
    # already expects strictness here and only this field disagreed.
    expires_in_days: StrictInt = Field(default=180, ge=0, le=3650)


class ApiTokenSelfTestIn(BaseModel):
    # The raw token, so the panel can ask "does this authenticate?" without
    # making a real bearer call - which would stamp last_used_at and destroy
    # the "never used" signal the token list exists to show.
    #
    # No password_confirm: this endpoint is a READ that reveals nothing the
    # caller cannot already see in the token list (name, scope, expiry), and
    # re-prompting on every Check button press would make it unusable. It is
    # rate-limited, audited, and never echoes the value back.
    token: str = Field(min_length=1, max_length=200)


class TemplateCreateIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=40, pattern=r"^[a-zA-Z0-9 _\-]+\z")
    protocols: List[Protocol] = Field(min_length=1, max_length=11)
    volume_gb: float = Field(ge=0.01, le=100000)
    days: StrictInt = Field(ge=1, le=3650)
    start_on_first_use: bool = False
    device_limit: Optional[StrictInt] = Field(default=None, ge=1, le=1000)

    @field_validator("volume_gb", mode="before")
    @classmethod
    def _num_tvolume(cls, v):
        return _reject_bool_str(v)


class TunnelSettingsIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    # Port 0/99999 passed the old [0-9]{1,5} pattern and became the target of
    # every subscription link and QR code ("https://host:0/sub/...").
    public_url: str = Field(
        default="",
        max_length=253,
        pattern=r"^(?:|https?://" + HOST_CORE + r"(:(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?)\z",
    )
    trusted_proxies: str = Field(default="", max_length=500)


class BlockedSiteIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    domain: str = Field(min_length=1, max_length=253, pattern=HOST_RE)
    enabled: bool = True


class BlockToggleIn(BaseModel):
    porn_enabled: bool = False


HOST_PORT_PAIRS_RE = r"^(?:|[0-9]{1,5}:[0-9]{1,5}(\s*,\s*[0-9]{1,5}:[0-9]{1,5})*)\z"
Transport = Literal[
    "tcp", "tcp-mux", "tcp-stealth", "tcp-pck", "udp", "kcp", "quic",
    "ws", "ws-mux", "wss", "wss-mux", "icmp", "ip-spoof",
    # SNI Spoofing: listed among the direct carriers upstream in v1.8.4 and
    # moved onto the setup-link wizard in v1.8.5. The panel could not offer it.
    "sni",
    # v2.0.0: kernel GRE as a direct carrier (plain IP protocol 47, unencrypted;
    # the wizard picks the gre or ip6gre variant from the address family).
    "gre",
]

# Named performance presets. v2.0.0 rebalanced the four v1.8-era choices into
# balance / turbo / aggressive, plus throughput - which only suits the plain
# udp+kcp+fec transport, where this process runs the congestion control itself
# (upstream: PresetSuitsTransport). "conservative" and "custom" no longer
# exist upstream; they are accepted ONLY so a node stored by an older panel
# still round-trips through PUT /api/nodes/{id} instead of becoming
# uneditable. The form no longer offers them as new choices and the guide
# tells the operator to re-apply the closest current preset.
BACKPACK_PRESET_VALUES = ("balance", "turbo", "aggressive", "throughput",
                          "conservative", "custom")
# What NEW nodes may be set to (the form's own list mirrors protocols).
BACKPACK_PRESET_LIVE_VALUES = ("balance", "turbo", "aggressive", "throughput")

# One host per comma-separated item: an IP, a domain or a CDN edge. The same
# HOST_CORE the two address fields already use, so a backup address is held to
# exactly the rule the primary ones are.
BACKUP_HOSTS_RE = r"^(?:|" + HOST_CORE + r"(\s*,\s*" + HOST_CORE + r")*)\z"


class TunnelNodeIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=40, pattern=r"^[a-zA-Z0-9 _\-]+\z")
    transport: Transport = "tcp"
    iran_ip: str = Field(min_length=3, max_length=253, pattern=r"^" + HOST_CORE + r"\z")
    kharej_ip: str = Field(min_length=3, max_length=253, pattern=r"^" + HOST_CORE + r"\z")
    tunnel_port: StrictInt = Field(ge=1, le=65535)
    forwarded_ports: str = Field(default="", max_length=200, pattern=HOST_PORT_PAIRS_RE)
    udp_forward: bool = False
    # BackPack v2.0.0 options. Every default is upstream's own default. The
    # two retired v1.8-era names stay in the Literal so a stored node still
    # passes validation; the validator below keeps throughput on the one
    # transport upstream applies it to.
    preset: Literal["balance", "turbo", "aggressive", "throughput",
                    "conservative", "custom"] = "turbo"
    # 0 means no limit, which upstream shows as infinity. The ceiling is the
    # largest preset on offer (10 TB) times a wide margin, not an arbitrary one.
    traffic_limit_gb: StrictInt = Field(default=0, ge=0, le=1024000)
    # 0 is off, upstream's default. The wizard's own dial is hourly.
    restart_hours: StrictInt = Field(default=0, ge=0, le=8760)
    backup_hosts: str = Field(default="", max_length=253, pattern=BACKUP_HOSTS_RE)

    @model_validator(mode="after")
    def _throughput_is_kcp_only(self):
        # Upstream v2.0.0 (PresetSuitsTransport): the Throughput preset only
        # suits the plain udp+kcp+fec transport - the one transport where this
        # process runs the congestion control itself. On the other KCP-family
        # carriers (xdi, spoof, pck) it would promise bandwidth the hand-built
        # packets cannot deliver, and on a TCP-based transport every knob it
        # changes belongs to the kernel.
        if self.preset == "throughput" and self.transport != "kcp":
            raise ValueError(
                "the throughput preset only applies to the udp + kcp + fec transport")
        return self

    @field_validator("forwarded_ports", mode="after")
    @classmethod
    def _check_ports(cls, v: str) -> str:
        # Range check as a real validator (not __init__): a ValueError here
        # becomes a 422 with the offending pair, not a 500. The regex allows
        # [0-9]{1,5}, so 99999:1 would otherwise slip through.
        if not v:
            return v
        seen = set()
        for pair in v.split(","):
            pair = pair.strip()
            if not pair:
                continue
            if ":" not in pair:
                raise ValueError("forwarded_ports must be like 443:8000")
            a, b = pair.split(":", 1)
            if not (a.isdigit() and b.isdigit() and 1 <= int(a) <= 65535 and 1 <= int(b) <= 65535):
                raise ValueError(f"port out of range in {pair!r}")
            if a in seen:
                raise ValueError(f"duplicate Iran port in {pair!r}")
            seen.add(a)
        return v


class InboundIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=32, pattern=r"^[a-zA-Z0-9_\-]+\z")
    protocol: InboundProtocol
    port: StrictInt = Field(ge=1, le=65535)
    host: str = Field(default="", max_length=253, pattern=r"^(?:" + HOST_CORE + r")?\z")
    enabled: bool = True
    node_id: Optional[StrictInt] = Field(default=None, ge=1)


class InboundPatchIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    enabled: Optional[bool] = None
    port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    host: Optional[str] = Field(default=None, max_length=253, pattern=r"^(?:" + HOST_CORE + r")?\z")
    node_id: Optional[StrictInt] = Field(default=None, ge=1)


class ServerNodeIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=40, pattern=r"^[a-zA-Z0-9 _\-]+\z")
    address: str = Field(min_length=3, max_length=253, pattern=r"^" + HOST_CORE + r"\z")
    check_port: StrictInt = Field(default=443, ge=1, le=65535)
    note: str = Field(default="", max_length=200)

    @field_validator("note", mode="before")
    @classmethod
    def _strip_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v


class ServerNodePatchIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    enabled: Optional[bool] = None
    address: Optional[str] = Field(default=None, min_length=3, max_length=253, pattern=r"^" + HOST_CORE + r"\z")
    check_port: Optional[StrictInt] = Field(default=None, ge=1, le=65535)
    note: Optional[str] = Field(default=None, max_length=200)

    @field_validator("note", mode="before")
    @classmethod
    def _strip_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v


class RestoreUserIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(pattern=USERNAME_RE)
    protocol: Protocol = "vless"
    protocols: str = Field(default="", max_length=200)
    note: str = Field(default="", max_length=200)
    volume_gb: float = Field(ge=0, le=100000)
    used_gb: float = Field(default=0, ge=0, le=1000000)
    token: str = Field(min_length=32, max_length=200)
    # Since v1.15.29 an exported token is a Fernet blob under the panel key, so
    # the old ^[a-f0-9]{32}$ pattern rejected every customer in a backup taken
    # by a current panel - the restore reported them as "skipped" and silently
    # re-provisioned them, which is the same class of data loss the empty-restore
    # guard exists to prevent. Both shapes are accepted: the bare hex an older
    # panel exported, and the ciphertext a current one does. The length bound
    # still applies, so a crafted file cannot push an unbounded string through.
    @field_validator("token")
    @classmethod
    def _token_shape(cls, v: str) -> str:
        if re.fullmatch(r"[a-f0-9]{32}", v):
            return v
        if re.fullmatch(r"[A-Za-z0-9_-]{80,}={0,2}", v):
            return v
        raise ValueError("token is neither a 32-hex token nor a Fernet blob")
    secret_data: str = Field(default="", max_length=40000)
    is_active: bool = True
    device_limit: Optional[StrictInt] = Field(default=None, ge=1, le=1000)
    start_on_first_use: bool = False
    duration_days: Optional[StrictInt] = Field(default=None, ge=1, le=3650)
    created_at: Optional[str] = None
    # Optional on purpose: a backup written by another tool (or a row that
    # never had a plan) carries null. It used to be a REQUIRED str, so such a
    # row failed validation and the restore counted it as "skipped" - the
    # customer silently vanished from the panel. The restore now re-derives a
    # sane expiry from duration_days instead of dropping the row.
    expires_at: Optional[str] = None
    last_fetch_at: Optional[str] = None
    last_fetch_ip: Optional[str] = Field(default=None, max_length=64)
    # TASK 001-C/D/F state. Every field is optional with a legacy default, so
    # a v9 backup (which has none of them) validates exactly as it did before.
    # owner_admin_id/group_id are SOURCE ids: main.py resolves them through
    # the backup's admin usernames and group names, never by raw id.
    owner_admin_id: Optional[StrictInt] = Field(default=None, ge=1, le=2**31 - 1)
    group_id: Optional[StrictInt] = Field(default=None, ge=1, le=2**31 - 1)
    total_used_gb: float = Field(default=0, ge=0, le=1000000)
    quota_period: str = Field(default="", max_length=12)
    quota_period_days: Optional[StrictInt] = Field(default=None, ge=1, le=365)
    quota_reset_anchor: Optional[str] = None
    quota_last_reset: Optional[str] = None
    quota_period_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)

    @field_validator("volume_gb", "used_gb", "total_used_gb",
                     "quota_period_volume_gb", mode="before")
    @classmethod
    def _num_restore(cls, v):
        return _reject_bool_str(v)

    @field_validator("note", mode="before")
    @classmethod
    def _strip_note(cls, v):
        if isinstance(v, str):
            return "".join(ch for ch in v if ord(ch) >= 32 or ch in "\n\r\t")
        return v


class RestoreAdminIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(pattern=USERNAME_RE)
    password_hash: str = Field(min_length=10, max_length=256)
    token_version: StrictInt = Field(default=0, ge=0, le=999999999)



# Defined here rather than next to the other API-token fields because
# ApiTokenCreateIn inherits it (see above): "re-prompt for a durable
# credential" is the same contract as backup / restore / apply-update.
class UpdateApplyIn(RestoreConfirmIn):
    # The exact commit the Update card showed. Required (checked after the
    # password, so a wrong password still reports 400 rather than 422) so the
    # panel installs what the operator reviewed, not whatever the branch points
    # at when the request lands.
    expected_sha: str = Field(default="", max_length=64)


class BackupIn(RestoreConfirmIn):
    # encrypt=True returns a Fernet-encrypted blob (key derived from
    # password_confirm via scrypt) instead of plaintext JSON. Use it when
    # storing backups off-server: the file then reveals nothing without
    # the admin password that created it.
    encrypt: bool = False


class RestoreEncryptedIn(RestoreConfirmIn):
    # Encrypted backup produced by POST /api/backup {"encrypt": true}.
    salt: str = Field(min_length=16, max_length=64, pattern=r"^[a-f0-9]+\z")
    payload: str = Field(min_length=10, max_length=100000000)
    # Password that encrypted the backup. Defaults to password_confirm
    # (common case: same admin password). Provide separately when the
    # backup was made under an older password.
    backup_password: str = Field(default="", max_length=128)


class RestoreIn(RestoreConfirmIn):
    zefira_backup: Literal[True]
    # Raw dicts on purpose: a backup is a mixed bag of versions, and one
    # unusable row (missing expiry, numeric string volume, bad enum) used to
    # 422 the WHOLE request - so a single corrupt customer lost every other
    # customer in the file. Rows are validated per-row inside the restore
    # transaction and the bad ones are skipped + counted.
    users: List[dict] = Field(max_length=10000)
    # Backup format version written by the exporter (a v9 file predates the
    # field). A version NEWER than this panel understands is refused whole
    # rather than half-imported - the old panel cannot know what it is missing.
    version: Optional[StrictInt] = Field(default=None, ge=0, le=1000000)
    # TASK 001-D: the group table the users' group_id values point into.
    # Raw dicts for the same per-row reason as `users`.
    user_groups: Optional[List[dict]] = Field(default=None, max_length=1000)
    # Raw dicts for the same reason as `users`: one admin row with a foreign
    # hash must be skipped, not 422 the whole restore.
    admins: Optional[List[dict]] = Field(default=None, max_length=50)
    settings: Optional[dict] = None
    templates: Optional[List[dict]] = Field(default=None, max_length=500)
    blocked_sites: Optional[List[dict]] = Field(default=None, max_length=600)
    api_tokens: Optional[List[dict]] = Field(default=None, max_length=100)
    inbounds: Optional[List[dict]] = Field(default=None, max_length=200)
    server_nodes: Optional[List[dict]] = Field(default=None, max_length=100)
    tunnel_nodes: Optional[List[dict]] = Field(default=None, max_length=100)
    # Identity of the source host's OpenVPN CA (from meta.ca_fingerprint).
    # Empty = older backup: treated as "unknown origin" -> OpenVPN client
    # credentials are re-issued against the local CA instead of imported.
    ca_fingerprint: str = Field(default="", max_length=64, pattern=r"^[a-f0-9]*\z")


class McpSettingsIn(BaseModel):
    """Operator-controlled MCP switches.

    StrictBool, not bool: a JSON "true" is a string to Pydantic's lax bool
    and an operator who sends one from a hand-written client should be told
    so, not have a switch flipped by a value they did not mean. The settings
    that matter here are whether an AI client may drive this panel at all.

    Every field defaults to None, meaning "not mentioned", and the route writes
    only what was supplied. That is the whole point of this class and it was
    the opposite before: with defaults of True/True/60 and an unconditional
    three-key write, a PUT of {"enabled": false} silently reset http_enabled
    to True and the call budget to 60. Measured against a running panel: an
    operator who had switched the HTTP transport OFF, then sent the one field
    they wanted to change, got the transport switched back on - fail-open, and
    invisible until they turned MCP on again.

    A patch that silently re-enables what you turned off is worse than no
    patch, so the missing-field case is now explicit on both sides: the handler
    writes only what arrived, and a caller who wants a full replace sends all
    three, which is exactly what the panel's own UI does.
    """
    model_config = ConfigDict(str_strip_whitespace=True)

    enabled: Optional[StrictBool] = None
    http_enabled: Optional[StrictBool] = None
    max_calls_per_min: Optional[StrictInt] = Field(default=None, ge=1, le=600)


# ---- TASK 001-E: bulk user operations --------------------------------------

BulkOp = Literal[
    "enable", "disable", "extend_days", "add_volume_gb", "set_group",
    "clear_group", "set_device_limit",
]


class BulkUsersIn(BaseModel):
    """One bulk operation over an EXPLICIT list of user ids.

    A server-side filter ("all users in group X") is deliberately absent:
    the caller must list the exact ids, and the response reports how many
    matched rows exist — so the operator always sees the scope of effect
    before anything is applied. Every op is idempotent-ish by design:
    re-running it re-applies the same absolute/relative change, and the
    response reports identical results, so a retried batch cannot double a
    relative delta invisibly (the per-user result names every change).
    """
    model_config = ConfigDict(str_strip_whitespace=True)

    op: BulkOp
    user_ids: List[StrictInt] = Field(min_length=1, max_length=2000)
    # Operation payloads (validated per-op by the endpoint):
    extend_days: Optional[StrictInt] = Field(default=None, ge=1, le=3650)
    add_volume_gb: Optional[float] = Field(default=None, ge=0.01, le=100000)
    set_group_id: Optional[StrictInt] = Field(default=None, ge=1, le=2**31 - 1)
    clear_group: bool = False
    set_device_limit: Optional[StrictInt] = Field(default=None, ge=0, le=1000)

    @field_validator("add_volume_gb", mode="before")
    @classmethod
    def _num_volume(cls, v):
        return _reject_bool_str(v) if v is not None else v

    @field_validator("user_ids", mode="before")
    @classmethod
    def _dedupe_ids(cls, v):
        # Preserve order, drop duplicates: a repeated id in the list must not
        # apply the same delta twice (the classic bulk double-apply bug).
        if isinstance(v, list):
            seen, out = set(), []
            for x in v:
                if x not in seen:
                    seen.add(x)
                    out.append(x)
            return out
        return v

    @model_validator(mode="after")
    def _op_payload(self):
        pairs = {
            "enable": (),
            "disable": (),
            "extend_days": (("extend_days",),),
            "add_volume_gb": (("add_volume_gb",),),
            "set_group": (("set_group_id",),),
            "clear_group": (("clear_group",),),
            "set_device_limit": (("set_device_limit",),),
        }
        needed = pairs.get(self.op, ())
        missing = [n for group in needed for n in group if getattr(self, n) is None]
        if missing:
            raise ValueError(
                "op %r requires: %s" % (self.op, ", ".join(missing)))
        if self.op == "set_group" and self.clear_group:
            raise ValueError("set_group and clear_group are mutually exclusive")
        return self
