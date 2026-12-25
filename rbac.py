"""Role-based access control for Zefira (TASK 001-B).

Design goals, in order:
  1. Fail closed. An unknown role, an unknown endpoint, a blank role string:
     every one of them is denied. Only "owner" passes an endpoint this module
     does not know about, which is what reproduces the power every admin had
     before roles existed.
  2. One place to look. The whole matrix lives here as data, so a reviewer
     reads one table instead of chasing Depends() lines across main.py.
  3. No new machinery. Roles are a fixed enum and capabilities are strings;
     there is no permission editor, no per-admin grants, nothing to persist.
     That is a deliberate Phase-1 limit: a flexible per-admin permission
     store would need its own admin UI, migration and audit trail, and the
     requirement says a role set with deny-by-default is enough.

Enforcement happens in main.require_admin (backend, on every authenticated
request) and in the /api/mcp tool endpoint, which authenticates by its own
token path. Hiding a button in the UI is not a control and never was.
"""

import re

# The role enum. Owner is special-cased below: it keeps full access to
# every endpoint, known and unknown, exactly like a pre-RBAC admin.
ROLES = ("owner", "admin", "reseller", "support", "viewer")

# Self-service endpoints every authenticated admin may use regardless of
# role: prove identity, change own password, log out. Listing them here
# (instead of in the matrix) keeps them working even when a role's matrix
# entry is later tightened.
SELF_PATHS = frozenset({
    ("GET", "/api/me"),
    ("POST", "/api/change-password"),
    ("POST", "/api/logout"),
    ("GET", "/api/appearance"),
})

# Capability names. Exported so main.py and tests reference one spelling.
CAP_STATS_READ = "stats.read"
CAP_MY_STATS = "my_stats.read"
CAP_USERS_READ = "users.read"
CAP_USERS_CREATE = "users.create"
CAP_USERS_UPDATE = "users.update"
CAP_USERS_BULK = "users.bulk"
CAP_USERS_DELETE = "users.delete"
CAP_USERS_RESET_TOKEN = "users.reset_token"
CAP_USERS_RESET_USAGE = "users.reset_usage"
CAP_USERS_RESET = "users.reset"
CAP_USERS_EXPORT = "users.export"
CAP_TEMPLATES_READ = "templates.read"
CAP_TEMPLATES_MANAGE = "templates.manage"
CAP_GROUPS_READ = "groups.read"
CAP_GROUPS_MANAGE = "groups.manage"
CAP_NODES_MANAGE = "nodes.manage"
CAP_REALITY_MANAGE = "reality.manage"
CAP_BLOCKER_MANAGE = "blocker.manage"
CAP_INBOUNDS_MANAGE = "inbounds.manage"
CAP_SETTINGS_MANAGE = "settings.manage"
CAP_APPEARANCE_MANAGE = "appearance.manage"
CAP_TELEGRAM_MANAGE = "telegram.manage"
CAP_AI_USE = "ai.use"
CAP_TOKENS_MANAGE = "tokens.manage"
CAP_MCP_USE = "mcp.use"
CAP_MCP_MANAGE = "mcp.manage"
CAP_UPDATE_MANAGE = "update.manage"
CAP_BACKUP_DOWNLOAD = "backup.download"
CAP_RESTORE_APPLY = "restore.apply"
CAP_AUDIT_READ = "audit.read"
CAP_ADMINS_MANAGE = "admins.manage"

_ROLE_SETS: dict[str, frozenset] = {
    "owner": frozenset(),  # special-cased: everything, always
    "admin": frozenset({
        CAP_STATS_READ,
        CAP_USERS_READ, CAP_USERS_CREATE, CAP_USERS_UPDATE, CAP_USERS_DELETE,
        CAP_USERS_BULK,
        CAP_USERS_RESET_TOKEN, CAP_USERS_RESET_USAGE, CAP_USERS_RESET,
        CAP_USERS_EXPORT,
        CAP_TEMPLATES_READ, CAP_TEMPLATES_MANAGE,
        CAP_GROUPS_READ, CAP_GROUPS_MANAGE,
        CAP_NODES_MANAGE, CAP_REALITY_MANAGE, CAP_BLOCKER_MANAGE,
        CAP_INBOUNDS_MANAGE,
        CAP_AUDIT_READ,
        CAP_MCP_USE,
        CAP_AI_USE,
    }),
    # TASK 001-C: the reseller role is now live. Every capability is
    # DATA-SCOPED in the API (a reseller request only ever sees and touches
    # rows whose owner_admin_id is its own id), so the caps below grant the
    # operation, never other resellers' customers:
    #   - users.read:    GET /api/users is filtered to own rows
    #   - users.create:  rows are stamped owner_admin_id = self
    #   - users.update:  ownership checked per row; usage fields denied
    #   - my_stats:      /api/my/stats aggregates ONLY own rows
    # Deletes, token/usage resets and templates' write side stay denied.
    "reseller": frozenset({
        CAP_USERS_READ, CAP_USERS_CREATE, CAP_USERS_UPDATE,
        CAP_TEMPLATES_READ, CAP_GROUPS_READ, CAP_MY_STATS,
    }),
    "support": frozenset({CAP_STATS_READ, CAP_USERS_READ, CAP_TEMPLATES_READ}),
    "viewer": frozenset({CAP_STATS_READ, CAP_USERS_READ}),
}

_OWNER_ONLY_FROZEN = ("owner",)


def _re(pattern: str) -> re.Pattern:
    return re.compile(pattern)


# (method, path-regex) -> capability. Ordered top-down; first match wins.
# IDs in paths accept only digits/known charsets, mirroring BOT_ALLOWED_RE.
_CAP_MAP: tuple[tuple[str, re.Pattern, str], ...] = (
    # Users
    ("GET", _re(r"\A/api/users\Z"), CAP_USERS_READ),
    ("GET", _re(r"\A/api/users/by-username/[A-Za-z0-9_]{3,32}\Z"), CAP_USERS_READ),
    ("GET", _re(r"\A/api/users/[0-9]{1,10}/qr\Z"), CAP_USERS_READ),
    ("GET", _re(r"\A/api/users/[0-9]{1,10}/config\Z"), CAP_USERS_READ),
    ("POST", _re(r"\A/api/users\Z"), CAP_USERS_CREATE),
    # TASK 001-E: bulk ops are an update over an explicit id list. Their own
    # capability (not users.update) because the id read is NOT ownership-
    # scoped: resellers must be refused even though they may PATCH their own
    # customers one by one. A scoped bulk is Phase 2.
    ("POST", _re(r"\A/api/users/bulk\Z"), CAP_USERS_BULK),
    ("POST", _re(r"\A/api/users/export\Z"), CAP_USERS_EXPORT),
    ("PATCH", _re(r"\A/api/users/[0-9]{1,10}\Z"), CAP_USERS_UPDATE),
    ("DELETE", _re(r"\A/api/users/[0-9]{1,10}\Z"), CAP_USERS_DELETE),
    ("POST", _re(r"\A/api/users/[0-9]{1,10}/reset-token\Z"), CAP_USERS_RESET_TOKEN),
    ("POST", _re(r"\A/api/users/[0-9]{1,10}/reset-usage\Z"), CAP_USERS_RESET_USAGE),
    ("POST", _re(r"\A/api/users/[0-9]{1,10}/reset\Z"), CAP_USERS_RESET),
    # Templates
    ("GET", _re(r"\A/api/templates\Z"), CAP_TEMPLATES_READ),
    ("POST", _re(r"\A/api/templates\Z"), CAP_TEMPLATES_MANAGE),
    ("DELETE", _re(r"\A/api/templates/[0-9]{1,10}\Z"), CAP_TEMPLATES_MANAGE),
    # TASK 001-D: user groups. Reading is for anyone who creates customers;
    # managing (create/patch/delete) is owner/admin only.
    ("GET", _re(r"\A/api/groups\Z"), CAP_GROUPS_READ),
    ("POST", _re(r"\A/api/groups\Z"), CAP_GROUPS_MANAGE),
    ("PATCH", _re(r"\A/api/groups/[0-9]{1,10}\Z"), CAP_GROUPS_MANAGE),
    ("DELETE", _re(r"\A/api/groups/[0-9]{1,10}\Z"), CAP_GROUPS_MANAGE),
    # Stats / system / audit
    ("GET", _re(r"\A/api/stats\Z"), CAP_STATS_READ),
    ("GET", _re(r"\A/api/system\Z"), CAP_STATS_READ),
    ("GET", _re(r"\A/api/audit\Z"), CAP_AUDIT_READ),
    # TASK 001-C: scoped self-statistics for resellers (own rows only).
    ("GET", _re(r"\A/api/my/stats\Z"), CAP_MY_STATS),
    # Infrastructure
    ("GET", _re(r"\A/api/nodes\Z"), CAP_NODES_MANAGE),
    ("POST", _re(r"\A/api/nodes\Z"), CAP_NODES_MANAGE),
    ("POST", _re(r"\A/api/nodes/[0-9]{1,10}/reveal-token\Z"), CAP_NODES_MANAGE),
    ("POST", _re(r"\A/api/nodes/[0-9]{1,10}/regen-token\Z"), CAP_NODES_MANAGE),
    ("DELETE", _re(r"\A/api/nodes/[0-9]{1,10}\Z"), CAP_NODES_MANAGE),
    ("GET", _re(r"\A/api/nodes/[0-9]{1,10}/guide\Z"), CAP_NODES_MANAGE),
    ("POST", _re(r"\A/api/nodes/[0-9]{1,10}/check\Z"), CAP_NODES_MANAGE),
    ("GET", _re(r"\A/api/server-nodes\Z"), CAP_NODES_MANAGE),
    ("POST", _re(r"\A/api/server-nodes\Z"), CAP_NODES_MANAGE),
    ("PATCH", _re(r"\A/api/server-nodes/[0-9]{1,10}\Z"), CAP_NODES_MANAGE),
    ("DELETE", _re(r"\A/api/server-nodes/[0-9]{1,10}\Z"), CAP_NODES_MANAGE),
    ("POST", _re(r"\A/api/server-nodes/[0-9]{1,10}/check\Z"), CAP_NODES_MANAGE),
    ("GET", _re(r"\A/api/inbounds\Z"), CAP_INBOUNDS_MANAGE),
    ("POST", _re(r"\A/api/inbounds\Z"), CAP_INBOUNDS_MANAGE),
    ("PATCH", _re(r"\A/api/inbounds/[0-9]{1,10}\Z"), CAP_INBOUNDS_MANAGE),
    ("DELETE", _re(r"\A/api/inbounds/[0-9]{1,10}\Z"), CAP_INBOUNDS_MANAGE),
    ("GET", _re(r"\A/api/reality/private\Z"), CAP_REALITY_MANAGE),
    ("POST", _re(r"\A/api/reality/generate\Z"), CAP_REALITY_MANAGE),
    ("POST", _re(r"\A/api/reality/import-pub\Z"), CAP_REALITY_MANAGE),
    ("POST", _re(r"\A/api/reality/short-ids\Z"), CAP_REALITY_MANAGE),
    ("GET", _re(r"\A/api/blocklist\Z"), CAP_BLOCKER_MANAGE),
    ("POST", _re(r"\A/api/blocklist\Z"), CAP_BLOCKER_MANAGE),
    ("DELETE", _re(r"\A/api/blocklist/[0-9]{1,10}\Z"), CAP_BLOCKER_MANAGE),
    ("PUT", _re(r"\A/api/blocklist/porn\Z"), CAP_BLOCKER_MANAGE),
    # Settings & appearance
    ("GET", _re(r"\A/api/settings\Z"), CAP_SETTINGS_MANAGE),
    ("PUT", _re(r"\A/api/settings\Z"), CAP_SETTINGS_MANAGE),
    ("GET", _re(r"\A/api/settings/diagnostics\Z"), CAP_SETTINGS_MANAGE),
    ("GET", _re(r"\A/api/ssl/status\Z"), CAP_SETTINGS_MANAGE),
    ("POST", _re(r"\A/api/ssl/issue\Z"), CAP_SETTINGS_MANAGE),
    ("POST", _re(r"\A/api/ssl/renew\Z"), CAP_SETTINGS_MANAGE),
    ("GET", _re(r"\A/api/tunnel-settings\Z"), CAP_SETTINGS_MANAGE),
    ("PUT", _re(r"\A/api/tunnel-settings\Z"), CAP_SETTINGS_MANAGE),
    ("PUT", _re(r"\A/api/appearance\Z"), CAP_APPEARANCE_MANAGE),
    # Telegram (settings, bot, shop, remote, center)
    ("GET", _re(r"\A/api/telegram(/.*)?\Z"), CAP_TELEGRAM_MANAGE),
    ("PUT", _re(r"\A/api/telegram(/.*)?\Z"), CAP_TELEGRAM_MANAGE),
    ("POST", _re(r"\A/api/telegram(/.*)?\Z"), CAP_TELEGRAM_MANAGE),
    # AI assistant
    ("GET", _re(r"\A/api/ai/settings\Z"), CAP_AI_USE),
    ("PUT", _re(r"\A/api/ai/settings\Z"), CAP_SETTINGS_MANAGE),
    ("POST", _re(r"\A/api/ai/test\Z"), CAP_AI_USE),
    ("POST", _re(r"\A/api/ai/chat\Z"), CAP_AI_USE),
    # Developer API tokens
    ("GET", _re(r"\A/api/api-tokens\Z"), CAP_TOKENS_MANAGE),
    ("POST", _re(r"\A/api/api-tokens\Z"), CAP_TOKENS_MANAGE),
    ("POST", _re(r"\A/api/api-tokens/self-test\Z"), CAP_TOKENS_MANAGE),
    ("DELETE", _re(r"\A/api/api-tokens/[0-9]{1,10}\Z"), CAP_TOKENS_MANAGE),
    # MCP
    ("GET", _re(r"\A/api/mcp/settings\Z"), CAP_MCP_MANAGE),
    ("PUT", _re(r"\A/api/mcp/settings\Z"), CAP_MCP_MANAGE),
    ("POST", _re(r"\A/api/mcp/test\Z"), CAP_MCP_MANAGE),
    ("POST", _re(r"\A/api/mcp\Z"), CAP_MCP_USE),
    # Update / backup / restore
    ("GET", _re(r"\A/api/update/status\Z"), CAP_UPDATE_MANAGE),
    ("POST", _re(r"\A/api/update/apply\Z"), CAP_UPDATE_MANAGE),
    ("POST", _re(r"\A/api/backup\Z"), CAP_BACKUP_DOWNLOAD),
    ("POST", _re(r"\A/api/restore(-encrypted)?\Z"), CAP_RESTORE_APPLY),
    # Admin management (this module's own subject)
    ("GET", _re(r"\A/api/admins\Z"), CAP_ADMINS_MANAGE),
    ("POST", _re(r"\A/api/admins\Z"), CAP_ADMINS_MANAGE),
    ("PATCH", _re(r"\A/api/admins/[0-9]{1,10}\Z"), CAP_ADMINS_MANAGE),
    ("POST", _re(r"\A/api/admins/[0-9]{1,10}/set-password\Z"), CAP_ADMINS_MANAGE),
)


def role_exists(role: object) -> bool:
    return isinstance(role, str) and role in ROLES


def resolve_cap(method: str, path: str) -> str | None:
    """The capability (method, path) requires, or None when unmapped.

    Unmapped means "no capability model has an opinion about this endpoint":
    owner keeps its historical full access, every other role is denied, which
    is the fail-closed answer for any endpoint added later without updating
    the matrix.
    """
    m = (method or "").upper()
    for meth, rx, cap in _CAP_MAP:
        if meth == m and rx.match(path):
            return cap
    return None


def self_allowed(method: str, path: str) -> bool:
    return ((method or "").upper(), path) in SELF_PATHS


def role_allows(role: str, method: str, path: str) -> bool:
    """The single authorization decision. Fail-closed at every branch.

    Self-service paths (who am I, change my password, log out) come first:
    any AUTHENTICATED admin may use them, even one whose role string is
    corrupt — /api/me is how that admin learns something is wrong with
    their account at all.
    """
    if role == "owner":
        return True
    if self_allowed(method, path):
        return True
    if not isinstance(role, str) or role not in ROLES:
        return False
    cap = resolve_cap(method, path)
    if cap is None:
        return False
    return cap in _ROLE_SETS.get(role, frozenset())
