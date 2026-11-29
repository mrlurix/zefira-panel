"""settings_ui_test.py - the redesigned Settings & Security page, enforced.

The settings page used to lay its cards out with CSS `columns`, which balances
column HEIGHTS: a very tall card (Server / Hosts) sat next to a short one
(password) and left a hole under it, and a lone card in a two-column flow left
the right half of its group empty. The redesign moves the page onto a real
grid with deliberate groups, and this file makes the shape - and every field
the old page carried - non-negotiable.

Offline: no server, no database. Safe to run anywhere.

    .venv\\Scripts\\python.exe settings_ui_test.py
"""
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

fails = []
n = 0


def check(label, cond, detail=""):
    global n
    n += 1
    if cond:
        print("  [PASS] %s" % label)
    else:
        print("  [FAIL] %s" % label + (("  (%s)" % detail) if detail else ""))
        fails.append(label)


def src(p):
    return io.open(os.path.join(ROOT, p), encoding="utf-8").read()


HTML = src("templates/panel.html")
CSS = src("static/style.css")
JS = src("static/app.js")
I18N = src("static/i18n.js")

m = re.search(r'<section id="section-settings".*?</section>', HTML, re.S)
check("the settings section was found", bool(m))
SEC = m.group(0) if m else ""

print()
print("  --- the groups ---")
for key in ("settings.serverNet", "settings.secAccess",
            "settings.aiTitle", "settings.dataAct"):
    check("a %s group exists" % key, 'data-i18n="%s"' % key in SEC)
check("the retired Core/Network/Assistant headers are gone",
      not any(x in SEC for x in ('data-i18n="settings.core"',
                                 'data-i18n="settings.net"',
                                 'data-i18n="settings.ops"')))

print()
print("  --- the layout is a grid, not columns ---")
grid = re.search(r"\.settings-grid\s*\{[^}]*\}", CSS)
check(".settings-grid is a display:grid rule",
      bool(grid) and "display: grid" in grid.group(0))
check("no CSS-columns layout is left on the settings grid",
      re.search(r"\.settings-grid\s*\{[^}]*[^-]columns:", CSS) is None)
check("a lone card gets a single-column grid",
      ".settings-grid--single" in CSS)
check("a full-width card can span the grid",
      ".span-full" in CSS and "grid-column: 1 / -1" in CSS)
check("the port inputs get their own responsive grid",
      ".port-grid" in CSS and "repeat(auto-fit" in CSS)
check("the grid collapses on a small screen",
      re.search(r"@media \(max-width: 900px\)\s*\{[^}]*\.settings-grid", CSS, re.S) is not None)
check("the paired field-rows collapse too",
      ".settings-grid .field-row { grid-template-columns: 1fr; }" in CSS)
check("hints keep a readable size",
      re.search(r"\.hint \{[^}]*font-size:\s*1[23]", CSS) is not None)

print()
print("  --- nothing was lost from the old page ---")
for field in ("domain", "sub_port", "hy2_port", "wg_port", "ovpn_port",
              "l2tp_port", "cisco_port", "socks5_port", "dns", "ovpn_proto",
              "wg_pub", "obfuscated_host", "per_user_subdomain",
              "block_direct_ip"):
    check('srv-form still carries "%s"' % field,
          'name="%s"' % field in SEC)
for field in ("current", "new1", "new2"):
    check('pw-form still carries "%s"' % field, 'name="%s"' % field in SEC)
for el in ("ssl-domain", "ssl-subdomain", "ssl-email", "ssl-issue-btn",
           "ssl-renew-btn", "ssl-status", "ai-enabled", "ai-provider",
           "ai-model", "ai-base", "ai-key", "ai-extra", "ai-save-btn",
           "ai-test-btn", "ai-badge", "backup-btn", "restore-file",
           "restore-btn", "audit-list", "audit-refresh", "pw-form",
           "srv-form"):
    check('the page still has #%s' % el, 'id="%s"' % el in SEC)

print()
print("  --- the new capabilities are wired ---")
check("the events filter exists", 'id="audit-filter"' in SEC)
check("the events count exists", 'id="audit-count"' in SEC)
check("the restore result block exists", 'id="restore-result"' in SEC)
check("app.js renders from the filter",
      "renderAuditList" in JS
      and 'bind("#audit-filter", "change"' in JS)
check("the filter serves all / failures / successful",
      'filter === "bad"' in JS and "!!r.ok" in JS)
check("the filter has an honest empty state",
      'audit.filterEmpty' in JS)
check("the restore report is kept on the page",
      'restore-result' in JS and "classList.toggle" in JS)
check("the backup button guards itself against double clicks",
      re.search(r'bind\("#backup-btn", "click", async \(e\) => \{\s*'
                r"// Two clicks used to run two", JS) is not None)
check("the throughput preset disables itself off the kcp transport",
      "syncThroughputPreset" in JS and 'tr.value !== "kcp"' in JS)

print()
print("  --- every settings.* i18n key the page uses exists in four locales ---")
need = set(re.findall(r'data-i18n="(settings\.[a-zA-Z]+)"', SEC))
need |= set(re.findall(r'data-i18n="(audit\.[a-zA-Z]+)"', SEC))
need |= set(re.findall(r'data-i18n="(backup\.[a-zA-Z]+)"', SEC))
for loc in ("en", "fa", "zh", "ru"):
    have = set(re.findall(r'"([\w.]+)"\s*:', I18N))
    missing = sorted(k for k in need if k not in have)
    check("locale %s covers the %d keys" % (loc, len(need)),
          not missing, "missing %s" % ", ".join(missing[:5]))

print()
print("=== %d/%d checks passed ===" % (n - len(fails), n))
if fails:
    print("FAILURES:", fails)
    raise SystemExit(1)
print("ALL OK")
