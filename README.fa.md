# زفیرا (Zefira)

[![License: MIT](https://img.shields.io/badge/License-MIT-red.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-live-brightgreen)](https://mrlurix.github.io/zefira-panel/)
[![Pentest](https://img.shields.io/badge/pentest-132%2F132-success)](https://github.com/mrlurix/zefira-panel/blob/main/attack_test.py)

> 🌐 **زبان‌ها:** [English](README.md) · **فارسی** · [中文](README.zh.md) · [Русский](README.ru.md)

> 📚 **مستندات: [mrlurix.github.io/zefira-panel](https://mrlurix.github.io/zefira-panel/)** — راهنمای نصب، راهنمای کاربر، مرجع API، پرسش‌های متداول.

پنل ساده برای مدیریت و فروش حساب VPN. به‌عنوان ابزاری خصوصی برای سرورهای خودم شروع شد و برای استفادهٔ عمومی تمیز شد.

با VLESS، VLESS-REALITY، VMess، Trojan، Shadowsocks، Hysteria2، WireGuard، OpenVPN، L2TP/IPsec، Cisco AnyConnect و SOCKS5 کار می‌کند. هر کاربر می‌تواند هم‌زمان چند پروتکل داشته باشد و **یک** لینک اشتراک می‌گیرد.

ساخته‌شده با FastAPI + SQLite. نیازی به Docker نیست، فقط پایتون.

### تصاویر

![ورود](screenshots/screenshot-login.png)
![داشبورد](screenshots/screenshot-dashboard.png)
![داشبورد کاربر](screenshots/screenshot-user-dashboard.png)
![تنظیمات ظاهر](screenshots/screenshot-appearance.png)

### نصب روی سرور

یک‌خطی:

```bash
curl -fsSL https://raw.githubusercontent.com/mrlurix/zefira-panel/main/install.sh | sudo bash
```

ترجیح می‌دهید اول بخوانید؟ دانلود کنید، نگاه کنید، سپس **همان** نسخه را اجرا کنید:

```bash
d="$(mktemp -d)"                       # پوشه‌ای خصوصی که فقط خودتان می‌خوانید
curl -fsSL -o "$d/install.sh" \
  https://raw.githubusercontent.com/mrlurix/zefira-panel/v1.15.67/install.sh
less "$d/install.sh"
sudo bash "$d/install.sh"
rm -rf "$d"
```

> هر دو کار می‌کنند. حالت یک‌خطی هرچه upstream در آن لحظه سرو می‌دهد را مستقیم به یک shell ریشه می‌فرستد، پس اگر برایتان مهم است که **چه** کدی به‌عنوان root اجرا شود، حالت دوم را به کار ببرید: در پوشه‌ای فرود می‌آید که `mktemp` همین الان برای شما ساخته (یک مسیر ثابت مثل `/tmp/zefira-inst` را کاربر محلی دیگری می‌تواند از قبل ساخته باشد و `mkdir -p` بی‌سروصدا روی پوشه‌ای که مالکش نیست موفق می‌شود)، و تگ `v1.15.67` خودِ نصب‌کننده را pin می‌کند.
>
> سپس نصب‌کننده کد پنل را از تگ انتشاری که همراهش می‌آید clone می‌کند. اگر می‌خواهید سخت‌گیرانه‌تر pin کنید و کامیت دقیق را نام ببرید:
>
> ```bash
> ZEFIRA_EXPECTED_SHA=<کامیت ۴۰ کاراکتری> sudo bash install.sh
> ```
>
> مگر آن‌که clone دقیقاً همان کامیت باشد رد می‌شود. `ZEFIRA_INSTALL_REF=main` رفتار قدیمی‌ترِ «دنبال شاخه رفتن» را برمی‌گرداند. نصب‌کننده همچنین استفاده از خودِ `/opt/zefira` به‌عنوان منبع را رد می‌کند: آن درخت برای حساب سرویس قابل‌نوشتن است، پس اعتماد به آن یک foothold سرویس را به root تبدیل می‌کند.

اسکریپت وابستگی‌های پایتون را نصب می‌کند، یک سرویس systemd می‌سازد و اطلاعات ورود اولیه را در `instance/first-run-credentials.txt` (mode 600) ذخیره می‌کند — با `sudo cat` بخوانید و بعد از اولین ورود حذفش کنید. روی Ubuntu / Debian / Alma / Rocky کار می‌کند (نیازمند پایتون ۳.۱۰ به بالا).

اگر گزینهٔ nginx فعال باشد، پنل فقط روی `127.0.0.1` گوش می‌دهد و فایروال فقط ۸۰/۴۴۳ را باز می‌کند؛ بدون آن، پنل روی پورت انتخابی HTTP ساده پاسخ می‌دهد، پس پیش از استفاده با حساب واقعی TLS را جلوی آن بگذارید.

برای حذف بعدی: `sudo bash install.sh --uninstall`

### نصب دستی

```bash
git clone https://github.com/mrlurix/zefira-panel.git
cd zefira-panel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --no-server-header --no-proxy-headers
```

روی `127.0.0.1` گوش بدهید و یک reverse proxy با TLS جلوی آن بگذارید. `--host 0.0.0.0` ورود ادمین را به‌صورت متن ساده منتشر می‌کند (بدون Secure cookie، بدون HSTS).

اجرای اول نام کاربری/گذرواژهٔ ادمین را در `instance/first-run-credentials.txt` (mode 600) می‌نویسد و فقط مسیر را چاپ می‌کند. اگر پیش از شروع `ZEFIRA_ADMIN_PASSWORD` را تنظیم کرده باشید، همان استفاده می‌شود.

> **دقیقاً یک worker اجرا کنید.** محدودکننده‌های نرخ، قفل‌های بازگردانی/به‌روزرسانی، حلقهٔ پایش نود و کش تنظیمات در حافظهٔ پروسه‌اند — `--workers N` بودجهٔ محدودیت نرخ را ضرب می‌کند و بازگردانی‌ها را درهم می‌آمیزد. با ماشین بیشتر مقیاس بگیرید، نه با worker بیشتر.
>
> این **اجرا می‌شود**، نه فقط توصیه: پنل هنگام راه‌اندازی `WEB_CONCURRENCY` را می‌خواند و بالای یک worker **از اجرا بازمی‌ماند** و می‌گوید چه چیزی خراب می‌شود. اگر واقعاً آن وضعیت را به ذخیرهٔ مشترک برده‌اید، `ZEFIRA_ALLOW_MULTI_WORKER=1` این را تأیید می‌کند — و هشدار می‌دهد که اگر محدودکننده‌ها مشترک نباشند، پنل محافظت‌نشده است.

ورود پیش‌فرض: `http://YOUR_SERVER_IP:8000`

### چه چیزی به دست می‌آورید

- کاربر با محدودیت ترافیک، تاریخ انقضا و یادداشت. اگر می‌خواهید تایمر فقط بعد از اولین اتصال شروع شود، start-on-first-use پشتیبانی می‌شود. دکمهٔ مداد هر ردیف یادداشت، حجم، انقضا و محدودیت دستگاه را ویرایش می‌کند.
- چند پروتکل برای هر کاربر، همه در یک اشتراک. از subscription های base64 معمولی و Clash YAML (`?format=clash`) پشتیبانی می‌کند. توضیح لینک نام کاربری ساده را نشان می‌دهد.
- فید اشتراک **فقط share link حمل می‌کند و هیچ چیز دیگر**. `WireGuard`، `OpenVPN`، `L2TP/IPsec` و `Cisco AnyConnect` پروتکل فایلی هستند — یک `.conf`/`.ovpn` URI نیست، پس هیچ importer لینکی نمی‌تواند آن را بخواند — و به‌صورت فایل تحویل می‌شوند: کارت داشبورد، دکمهٔ **Download config** هر کاربر، یا ZIP. بنابراین پلنی که *فقط* از پروتکل‌های فایلی ساخته شده چیزی برای فهرست‌کردن ندارد، و فید به‌جای صفحه‌ای از متن غیرقابل‌پارس، `422` برمی‌گرداند با همین دلیل. پیش از v1.15.8 این فایل‌ها زیر یک هدر `### OpenVPN ###` درون فید-inline می‌شدند؛ کلاینت فقط آن یک خط `#` را رد می‌کرد و نود خط بعدی را به‌عنوان نود تحویل می‌گرفت.
- داشبورد مرورگر: باز کردن لینک اشتراک در مرورگر مصرف، لینک‌ها، QR و اپ‌ها را نشان می‌دهد؛ کلاینت‌های VPN همیشه بایت خام می‌گیرند.
- Inbounds: برای هر پروتکل پورت/میزبان اضافه تعریف کنید و هر کاربر برای همهٔ آن‌ها لینک می‌گیرد. inbounds را به نودهای سرور pin کنید — نودهای آفلاین خودکار از لینک‌ها کنار گذاشته می‌شوند.
- نودهای سرور: ثبت سرورهای راه دور با بررسی سلامت هر ۵ دقیقه، latency و uptime؛ بررسی on-demand، فعال/غیرفعال‌سازی، حذف ایمن.
- ضدسانسور: کلیدهای REALITY را داخل پنل تولید کنید، لینک‌ها از `xtls-rprx-vision` استفاده می‌کنند و SNI خودکار می‌چرخد.
- سخت‌سازی انتقال: اثر انگشت uTLS را انتخاب کنید (پیش‌فرض `chrome`) که در لینک‌های VLESS/VMess/Trojan/REALITY و Clash نوشته می‌شود، برای Hysteria2 پسورد obfs نوع Salamander یا محدودهٔ پرش پورت بگذارید، و به هر کاربر یک SNI پایدار REALITY بدهید. دو گزینهٔ Hysteria2 پیش‌فرض خاموش‌اند و به هم‌سان‌سازی سرور نیاز دارند؛ اثر انگشت و SNI هر کاربر تغییری در سرور لازم ندارند.
- نودهای تونل BackPack: برای سرورهای ایران/خارج تونل بسازید، راهنمای راه‌اندازی را با توکن پرشده دانلود کنید و بررسی کنید که آیا سمت ایران در دسترس است. پنل روی BackPack **v1.8.5** سنجاق شده و گزینه‌های جدیدش را به‌صورت فیلد واقعی در اختیار می‌گذارد: **سقف ترافیک** هر تونل، **زمان‌بندی ری‌استارت** برای هر دو سر، **آدرس‌های پشتیبان** که وقتی میزبان ایران پاسخ نداد سوئیچ می‌کنند، و **پروفایل کارایی** (`turbo` / `aggressive` / `conservative` / `custom`). هر تونل هم **SNI** خودش را برای carrier جِعل حمل می‌کند.
- کد QR برای هر اشتراک، دانلود ZIP برای کانفیگ‌ها.
- حباب دستیار AI: کمک‌کنندهٔ داخل پنل (Groq-محور، OpenAI/Anthropic/Gemini/Ollama) برای تازه‌واردان.
- به‌روزرسانی یک‌کلیکی از GitHub با پیش‌نمایش changelog، درست داخل پنل.
- **Developer API**: توکن‌های scopeدار (`zfp_…` bearer) برای ربات‌های تلگرام و داشبوردها — بدون نیاز به هدر CSRF. Scopeها: `full` یا کم‌اختیارترین `bot` (فقط فهرست/ساخت کاربر). بخش Developer API داخل پنل توکن‌هایت را فهرست می‌کند، یکی می‌سازد و یک نمونهٔ آمادهٔ اجرا نشان می‌دهد.
- شخصی‌سازی کامل: رنگ تم، نام برند، پیام داشبورد — به‌علاوهٔ **چیدمان منو** که می‌توانید جابه‌جا و کوتاهش کنید (Dashboard، Users، Inbounds، Personalize و Settings همیشه می‌مانند)، و نمایش/پنهان‌کردن هر کارت روی خودِ داشبورد مشتری.
- دروازهٔ گذرواژهٔ قوی روی عملیات حساس، لاگ ممیزی کامل، آمار سیستم، اعلان تلگرام در صورت تمایل.
- پشتیبان‌گیری/بازیابی JSON (هر دو با تأیید گذرواژه)، پشتیبان رمزگذاری‌شدهٔ اختیاری. همچنین همهٔ تنظیمات را import/export می‌کند.
- به‌عنوان کاربر سیستمی بدون امتیاز `zefira` اجرا می‌شود (هرگز root)؛ سهمیهٔ حجم روی اشتراک‌ها اعمال می‌شود.

راهنماهای کامل در سایت مستندات (لینک بالا).

### تنظیماتی که شاید بخواهید عوض کنید

بیشتر چیزها داخل خود پنل است: **Settings -> Server / Hosts Settings** (دامنه، پورت‌ها، DNS، تنظیمات REALITY) و **Settings -> Remote Access** (URL عمومی، پروکسی‌های مورد اعتماد).

اگر فایل env را ترجیح می‌دهید، `.env.example` را به `.env` کپی کنید. متغیرهای env فقط به‌عنوان پیش‌فرض در اولین اجرا استفاده می‌شوند.

### امنیت

سعی کردم سفت نگه دارم: scrypt برای گذرواژه‌ها، JWT در کوکی‌های HttpOnly، محدودسازی نرخ روی ورود (به تفکیک IP مبدأ، پیش از هر هش)، بررسی CSRF، سخت‌گیرانه CSP، کوئری‌های پارامتری، بدون innerHTML برای دادهٔ کاربر، و لاگ ممیزی.

**آنچه رمزنگاری می‌شود:** اطلاعات تلگرام/AI، کلیدهای میزبان REALITY و WireGuard، توکن‌های تونل و پشتیبان‌های رمزگذاری‌شده (AES/Fernet با `instance/secret.key`). **آنچه رمزنگاری نمی‌شود:** اعتبارهای VPN هر مشتری در پایگاه داده (`secret_data`) — JSON ساده در `instance/zefira.db` و در پشتیبان رمزنگاری‌نشده، به‌عمد تا پنل بتواند لینک‌ها را بدون یک دور decrypt بازسازی کند. پایگاه داده و پشتیبان‌های رمزنگاری‌نشده را **اعتبار مشتری** بدانید: `instance/` را روی `700` نگه دارید، از پشتیبان رمزگذاری‌شده یا رمزنگاری کل دیسک استفاده کنید، و [SECURITY.md](SECURITY.md) را ببینید.

### اجرای تست‌ها

[مجموعه‌های تست](#اجرای-تستها) از بیرون به پنل در حال اجرا ضربه می‌زنند. پنل را بالا بیاورید، سپس هرکدام را اجرا کنید (بین مجموعه‌ها پنل را ری‌استارت کنید). برای اجرای همه با هم: `python run_all_tests.py admin YOURPASS`. مجموعه‌ها مستقل از ترتیب‌اند و در پایان همه به تنظیمات پیش‌فرض کارخانه برمی‌گردند.
در مجموع 72 مجموعهٔ تست هست: 22 تا زنده که به پنل در حال اجرا نیاز دارند و 50 تا ایستا که به چیزی نیاز ندارند.

آن را روی یک کپی از مخزن اجرا کنید: هارنس بین مجموعه‌ها پایگاه داده را ریست می‌کند و تا وقتی `ZEFIRA_ALLOW_REAL_INSTANCE_TESTS=1` صریحاً تنظیم نشود، به `instance/` واقعی دست نمی‌زند.

مجموعه‌های زنده فقط وقتی اجرا می‌شوند که پنل هدف را صریحاً نام ببرید (آرگومان URL یا `ZEFIRA_LIVE_TARGET`)؛ هیچ پیش‌فرض ضمنی وجود ندارد.


**فهرست کامل مجموعه‌ها و آنچه پوشش می‌دهند**

**زنده** — به پنل در حال اجرا نیاز دارند:

```bash
python security_test.py      http://127.0.0.1:8000 admin YOURPASS  # سوءاستفاده/دفاع
python functional_test.py    http://127.0.0.1:8000 admin YOURPASS  # جریان‌های سرتاسری
python feature_test.py       http://127.0.0.1:8000 admin YOURPASS  # پوشش قابلیت‌ها
python attack_test.py        http://127.0.0.1:8000 admin YOURPASS  # پروب‌های حملهٔ زنده
python attack_quota_test.py  http://127.0.0.1:8000 admin YOURPASS  # مرزهای سهمیه/اسکیما
python attack_paths_test.py  http://127.0.0.1:8000 admin YOURPASS  # مسیرهای اپراتور
python admin_rbac_test.py       http://127.0.0.1:8000 admin YOURPASS  # multi-admin + RBAC
python user_groups_test.py http://127.0.0.1:8000 admin YOURPASS  # user groups
python bulk_ops_test.py    http://127.0.0.1:8000 admin YOURPASS  # bulk user operations
python periodic_quota_test.py http://127.0.0.1:8000 admin YOURPASS  # periodic quotas
python frontend_bugs_test.py http://127.0.0.1:8000 admin YOURPASS  # رگرسیون فرانت‌اند
python panel_sections_test.py http://127.0.0.1:8000 admin YOURPASS  # بخش‌های پنل
python security_audit_test.py http://127.0.0.1:8000 admin YOURPASS
python mcp_routes_test.py      http://127.0.0.1:8000 admin YOURPASS   # the MCP panel routes, end to end
python mcp_conformance_test.py http://127.0.0.1:8000 admin YOURPASS   # MCP conformance, real SDK, both transports  # ممیزی امنیتی
python telegram_center_test.py http://127.0.0.1:8000 admin YOURPASS   # مرکز تلگرام، تتراپی، استقرار راه دور
python settings_cards_test.py http://127.0.0.1:8000 admin YOURPASS  # هر کارت تنظیمات، سرتاسری
```

`feature_test.py` قابلیت‌های پنل را بخش‌بخش پیمایش می‌کند و ادعا می‌کند هر قابلیت واقعاً **قابل استفاده** است (لینک واقعی در اشتراک، QR قابل رمزگشایی، آرشیو کانفیگ کارکننده، ماتریس scope ربات، round-trip پشتیبان/بازیابی…) نه صرفاً در دسترس. `attack_test.py` خودش ترافیک خصمانه را شلیک می‌کند: جعل هدر، XSS ذخیره‌شده، path traversal، بدنه‌های بیش‌ازحد/تودرتو، ترفندهای یونیکد/encoding، timing oracle، سیل ورود، تلاش برای بیرون‌انداختن limiter، و کل ماتریس احراز هویت.

**بدون سرور** — کد واقعی را اجرا می‌کنند نه اینکه بخوانند، چون هر نقص زیر از بازبینی در سطح منبع رد شده بود:

```bash
python installer_test.py         # تضمین‌های نصب‌کننده، به‌صورت گارد ایستا
python dashboard_link_test.py    # لینک داشبورد مشتری، در نصط با دامنهٔ حدسی
python proxy_trust_test.py      # اعتماد به پروکسی و توافق client IP
python link_encoding_test.py    # کدگذاری توضیح share-link
python update_guard_test.py     # گارد نفوذ runtime در به‌روزرسان
python migration_guard_test.py  # مراحل مهاجرت اسکیما، هرکدام تراکنش مستقل
python env_symlink_guard_test.py # نوشتن .env از طریق symlink توسط نصب‌کننده
python bump_assets_guard_test.py# ورودی‌های bump کردن asset مستندات
python i18n_test.py             # قالب‌ها و JS پنل در برابر همهٔ localeها
python docs_coverage_test.py    # هر endpoint، بخش و تنظیم مستند شده
python secret_at_rest_test.py  # اسرار مشتری روی دیسک رمزنگاری شده
python security_hardening_test.py  # سخت‌سازی audit: بودجهٔ افشای راز، scope با fail-closed
python subscription_token_test.py  # توکن اشتراک روی دیسک خوانا نیست
python installer_unit_test.py  # امنیت heredoc در نصب‌کننده
python installer_guard_test.py  # گاردهای symlink و بنر نصب‌کننده
python api_scope_test.py  # کنترل scope توکن API
python api_coverage_test.py  # مرجع API همهٔ مسیرها را پوشش می‌دهد
python settings_guard_test.py  # گاردهای تنظیمات و دانلود
python settings_ui_test.py     # صفحهٔ بازطراحی‌شدهٔ تنظیمات فیلدهایش را نگه می‌دارد
python restore_guard_test.py  # گاردهای بازیابی، snapshot و سقف توکن
python telegram_hint_test.py  # راهنمای خطای تلگرام
python operability_test.py  # رد کردن چند worker، هم‌بستگی درخواست، پوشش type hint
python settings_groups_test.py  # تنظیمات گروه‌بندی شده و چیزی گم نشده
python release_notes_test.py  # یادداشت انتشار کهنه نیست
python readme_i18n_test.py  # هماهنگی ترجمه‌های README
python harness_login_test.py  # تست‌ران به ادمین می‌رسد
python update_status_latency_test.py                  # صفحهٔ به‌روزرسانی هرگز منتظر گیت‌هاب نمی‌ماند
python backpack_tunnel_test.py               # قابلیت‌های تانل BackPack v1.8.5
python ai_url_guard_test.py                 # URL درخواست هوش مصنوعی با پایهٔ اعتبارسنجی‌شده یکی است
python reliability_guards_test.py   # the defects an agent sweep found stay fixed
python migration_run_test.py       # the migration list, executed
python security_doc_test.py              # the security policy states no coverage figure
```

**بدون سرور (۲ اسکریپت Node)** — برای چهار زبان سایت مستندات:

```bash
node i18n_dict_check.js         # دیکشنری‌های مستندات، بارگذاری و بازرسی‌شده
node i18n_render_check.js
python audit_retention_test.py                       # audit retention figure matches the code
python type_hints_test.py                              # type annotations do not regress
python menu_order_test.py                               # the three menu orders agree
python api_response_shapes_test.py                  # API reference matches reality (live)
python logging_format_test.py                       # the log format, plain and JSON
python key_loss_test.py                            # a missing master key cannot be silent
python restore_report_test.py                       # the restore report says what was lost
python restore_integrity_test.py                    # backup/restore keeps every exported field
python periodic_quota_concurrency_test.py           # quota accounting under concurrency
python reseller_group_isolation_test.py             # reseller group counters are scoped
python group_protocol_isolation_test.py             # group protocol policy on moves
python real_instance_guard_test.py                  # tests cannot write the real instance
python mcp_client_ip_test.py                       # an MCP call is attributed to its caller
python client_ip_test.py                            # who a request is counted as
python mcp_tools_test.py                                 # the MCP tool table
python mcp_docs_test.py                              # the MCP tool table in the reference
python mcp_exec_test.py                                  # MCP call building and the HTTP executor
python mcp_asgi_exec_test.py                             # the in-panel MCP executor
python mcp_protocol_test.py                              # MCP JSON-RPC dispatch
python mcp_stdio_test.py                                 # the MCP stdio transport
python mcp_guards_test.py                                # MCP bug-hunt regression guards       # رندرر مستندات، با ورودی‌های خصمانه
```

`i18n_dict_check.js` وجود دارد چون مستندات چهار زبان است که باید هماهنگ بمانند و هیچ‌چیز این را بررسی نمی‌کرد. فایل `docs/assets/i18n.js` را بارگذاری می‌کند، همان شیئی را که مرورگر می‌گیرد می‌خواند، و روی کلیدی که در هر زبانی گم یا خالی است، مقداری که دو ورودی به‌هم‌چسبیده دارد، mojibake، صفت `data-i18n` با املای اشتباه، و صفحه‌ای که به کلیدی ارجاع می‌دهد که در هیچ زبانی نیست شکست می‌خورد. برای مقادیری که **یکسان با انگلیسی** هستند گزارش می‌دهد ولی شکست نمی‌خورد، چون گاهی درست است: `GitHub Security Advisories` نام رسمی قابلیت گیت‌هاب است.

پس از ویرایش هر چیزی زیر `docs/`، اجرا کنید `python docs/build_index.py`. این فهرست جست‌وجو را بازمی‌سازد، به هر سرتیتر لنگر پایدار می‌دهد، و **خودش** شمارندهٔ cache-bust دارایی‌ها را از طریق `docs/bump_assets.py` بالا می‌برد. آن بخش تزئینی نیست: شمارنده چهارده جا زندگی می‌کند، و بالا بردنش فقط در دوازده صفحه باعث می‌شود `docs.js` و `support-ai.js` نسخهٔ **قبلی** `search-index.json` و `site-knowledge.json` را بگیرند — HTML تازه، نتایج جست‌وجوی کهنه، و ربات پشتیبانی که از پایگاه دانش هفتهٔ قبل جواب می‌دهد.

شمارش هر مجموعه عمداً اینجا نوشته نمی‌شود: با هر چک جدید تغییر می‌کند، و عددی که کهنه شده باشد از نداشتن عدد بدتر است چون چیزی به‌نظر می‌رسد که بتوان با آن مقایسه کرد. از خودِ اجرا بخوانید — هر مجموعه `N/N checks passed` چاپ می‌کند.

### وابستگی‌ها

`requirements.txt` پین‌های **مستقیم** نگهداری‌شده توسط انسان را دارد (آنچه را عمداً ارتقا می‌دهید). `requirements.lock` مجموعهٔ کاملاً حل‌شده و **قفل‌شده با hash** است که `install.sh` و به‌روزرسان داخل پنل واقعاً نصب می‌کنند:

```bash
pip install --require-hashes --no-deps -r requirements.lock
```

پین‌های دقیق top-level هرگز گراف وابستگی‌های غیرمستقیم را pin نکردند — `uvicorn[standard]` به‌تنهایی یک dozen بازهٔ نسخه را می‌کشد — پس دو نصب از یک `requirements.txt` یکسان می‌توانستند کد متفاوتی اجرا کنند. بعد از ویرایش `requirements.txt` قفل را دوباره بسازید، سپس تأییدش کنید:

```bash
python tools_lock.py
python verify_lock_hashes.py
```

> **همیشه verifier را اجرا کنید.** قفل روی یک ماشین ساخته و روی ماشین دیگری نصب می‌شود، و hashای که فقط پلتفرم ماشین سازنده را پوشش دهد نصب را روی سرور قطع می‌کند — یا بدتر، قفلی به‌جا می‌گذارد که هیچ‌چیز را تأیید نمی‌کند. نسخهٔ قبلی `tools_lock.py` فقط artifactهایی را ثبت می‌کرد که می‌توانست محلی دانلود کند، که ۱۱ بسته از ۳۱ بسته را روی لینوکس غیرقابل‌نصب می‌گذاشت. `verify_lock_hashes.py` هر hash ثبت‌شده را در برابر PyPI بررسی می‌کند.

### بات تلگرام

پنل یک فروشگاه فروش بات تلگرام دارد و مثال‌های فروشنده در `examples/` هستند:

- **روش‌های ربات:** `/start`, `/buy`, `/my`, فراخوانی برنامهٔ `buy:<n>` و handlerٔ تأیید `pre_checkout`. `/buy` صفحهٔ کلید برنامه را ارسال می‌کند، فاکتور Stars تلگرام را از طریق `TG_PROVIDER_TOKEN` می‌فرستد و وقتی تلگرام پیش‌پرداخت را تأیید کرد، مشتری را با برنامهٔ انتخابی می‌سازد و لینک اشتراک را تحویل می‌دهد؛ `/my` حساب خودِ کاربر را می‌خواند. بدون `TG_PROVIDER_TOKEN` فروشگاه پیام نه‌تنظیم‌شده را برمی‌گرداند.

- **قابلیت‌ها:** برنامه‌های پولی با Stars تلگرام؛ فقط گفتگوی خصوصی (لینک‌های اشتراک اعتبار bearer هستند)؛ اعلان‌های پنل (ساخت/حذف کاربر و قفل brute-force) از طریق توکن و chat id ربات.

- **کاربرد:** `examples/telegram-bot-python` یا `examples/telegram-bot-node` — `TELEGRAM_BOT_TOKEN`, `ZEFIRA_URL`, `ZEFIRA_API_TOKEN` (اسکوپ `bot`) و `TG_PROVIDER_TOKEN` را تنظیم کن، ربات را اجرا کن؛ مشتریان از `/buy` برنامه می‌گیرند، حساب و لینک فوری می‌گیرند، `/my` مصرف را نشان می‌دهد.

- **مدیریت:** خود ربات با توکن اسکوپ `bot` می‌تواند کاربران را لیست و ایجاد کند؛ مدیریت مخرب به توکن ادمین خودت نیاز دارد.

به بخش کامل [بات تلگرام در مستندات](https://mrlurix.github.io/zefira-panel/user-guide.html#telegram-bot) مراجعه کن و `examples/telegram-bot-python/README.md` / `examples/telegram-bot-node/README.md` را ببین.

### API

یک REST API معمولی است، همه زیر `/api/*`. برای جدول کامل صفحهٔ Docs داخل پنل را ببینید، یا هنگام کار با پنل ابزار توسعه‌دهندهٔ مرورگر را باز کنید.

### مجوز

MIT — [LICENSE](LICENSE) را ببینید. هر کاری دوست دارید بکنید، فقط اعلان را نگه دارید.

### کمک مالی

اگر زفیرا به شما کمک کرد، پشتیبانی از آن را در نظر بگیرید: آدرس کیف پول در [صفحهٔ حمایت](https://mrlurix.github.io/zefira-panel/donate.html).

```text
TRX BEP-20:    0x4caF4EfDe83784351ED81e39f56e5dB49FE8FE18
ETH BEP-20:    0x4caF4EfDe83784351ED81e39f56e5dB49FE8FE18
USDC BEP-20:   0x4caF4EfDe83784351ED81e39f56e5dB49FE8FE18
```

---

اگر خوشتان آمد، یک ستاره بدهید. issue و PR خوش‌آمدند.

[English](README.md) · **فارسی** · [中文](README.zh.md) · [Русский](README.ru.md)