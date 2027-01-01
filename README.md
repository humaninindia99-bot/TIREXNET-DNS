# TIREXNET DNS

کانفیگ و موتور اختصاصی DNS با تگ `tirexnet` — ترکیب نقاط قوت SlipGate / SlipNet / Soar / CottenDNS / WhiteDNS با پیاده‌سازی اصلی خودمان (بدون کپی کد؛ لایسنس‌های آن‌ها AGPL/source-available است).

## چرا برای اینترنت ملی؟
- **مولتی‌پث**: هم‌زمان چند ریزالور داخلی (IR) + جهانی، امتیازدهی RTT/خطا، کشف ریزالور سالم (`scan`)
- **کوئری‌های مختلف**: چرخش `TXT / AAAA / HTTPS / CNAME / MX / SRV / A` — اگر TXT فیلتر شد بقیه می‌مانند
- **UDP + TCP/53**: اگر UDP بسته شد خودکار TCP
- **مستقیم به authoritative** هم ممکن است (ریزالور = IP سرور خودت)
- کوئری کوچک (MTU قابل تنظیم، پیش‌فرض 110) برای شبکه‌های سخت، ARQ با بیت‌مپ ACK + FEC
- کریپتو: X25519 + HKDF + ChaCha20-Poly1305، هندشیک امضاشده با کلید سرور، توکن کاربر داخل هندشیک رمز شده
- **سهمیه واقعی**: حجم/انقضا/فعال-غیرفعال per-user روی سرور شمرده می‌شود (برخلاف Soar direct که سهمیه ندارد)
- صادقانه: اگر DNS کاملاً دیوارکشی شود و هیچ ریزالوری به سرور خارجی نرسد، هیچ تونل DNSی کار نمی‌کند. سرعت واقع‌بینانه ده‌ها تا صدها KB/s برای هر کاربر است.

## نصب پنل — فقط دو مرحله
پیش‌نیاز: یک VPS خارج و یک دامنه. همین یک دستور را روی سرور بزن:
```bash
curl -fsSL https://raw.githubusercontent.com/humaninindia99-bot/TIREXNET-DNS/main/install.sh | sudo bash
```
اسکریپت فقط دو چیز می‌پرسد و تمام:
1. **دامنه NS تونل** (مثلاً `t.example.com`)
2. **رمز ورود پنل**

بقیه خودکار است: دانلود آخرین نسخه، نصب پیش‌نیازها، پیدا کردن IP عمومی، باز کردن پورت‌های 53 و 2087 در فایروال روشن، ساخت سرویس و تست سلامت پنل. آخر کار لینک پنل (`http://IP:2087`) و دو رکوردی که باید در DNS دامنه بزنی را نشان می‌دهد:
```
A    ns.t.example.com  ->  IP سرور
NS   t.example.com     ->  ns.t.example.com
```
در Cloudflare هر دو رکورد خاکستری (DNS only) باشند. بعد وارد پنل شو، کاربر بساز و کانفیگ `tirexnet://...#tirexnet` را کپی کن. اجرای دوباره همین دستور، پنل را با حفظ کاربران و دیتابیس به‌روز می‌کند.

## کلاینت
```bash
python3 -m tirexnet_dns client 'tirexnet://...#tirexnet' --socks 1080
python3 -m tirexnet_dns scan t.example.com
```
موتور اندروید: `android/TirexNetDnsEngine.kt` — موتور ویندوز: `windows/TirexNetDnsEngine.cs`
(در اپ TIREXNET با اسکریپت `scripts/apply_to_tirexnet_app.py` اضافه می‌شوند؛ ایمپورت کانفیگ با پیشوند `tirexnet://`.)

## تست
```bash
python3 tests/test_e2e.py   # handshake + SOCKS5 + echo + quota counting, loopback
```

## ساختار
`tirexnet_dns/engine.py` پروتکل/وایر/DB · `server.py` سرور authoritative UDP+TCP · `client.py` مولتی‌پث+SOCKS5+اسکنر · `panel.py` پنل وب · `crypto.py` کریپتو stdlib

## آپدیت خودکار (مثل 3x-ui / پاسارگاد)
داخل پنل بخش «آپدیت پنل»: چک کردن نسخه جدید از گیت‌هاب، بنر نسخه جدید، نصب با یک کلیک + ری‌استارت خودکار سرویس (قبلش از دیتابیس بکاپ گرفته می‌شود). کلید «آپدیت خودکار» را روشن کنی هر ۶ ساعت خودش چک و نصب می‌کند. از ترمینال سرور هم: `tirexnet-dns-update`.
ظاهر پنل هم‌سبک مینی‌اپ TirexNet است: زرشکی/نارنجی/کرم، کارت‌های ضخیم با سایه، کارت تیره مصرف کل، دسترسی سریع و ناوبری پایین.

## موتور v2 (1.2.0)
- رزولور هوشمند: امتیاز زنده RTT/jitter/کیفیت، cooldown نمایی، امتیاز جدا برای UDP/TCP/DoH و هر qtype؛ TXT به‌خاطر ظرفیت دان‌استریم بیشتر وزن بیشتری دارد.
- multipath واقعی: چند worker موازی (پیش‌فرض کانفیگ پنل `parallel=3`)، fallback خودکار UDP → TCP/53 → DoH (RFC8484).
- MTU تطبیقی بین `mtu_min` تا `mtu_max` (محدود به طول qname)، ARQ با RTO تطبیقی و fast-retransmit، FEC واقعی XOR که یک وایر گمشده در هر گروه را بازیابی می‌کند (وایر parity برای موتور v1 نادیده گرفته می‌شود).
- backpressure: صف ارسال و پنجره unacked محدود؛ reconnect سریع با jitter؛ keepalive و pacing برای poll خالی؛ `status()`/`GetStatus()` وضعیت واقعی اتصال/رزولور/ترنسپورت/سرعت/خطا را می‌دهد.
- سازگاری عقب‌رو: کانفیگ v1 با موتور v2 و کانفیگ v2 با موتور v1 کار می‌کند؛ فیلدهای جدید اختیاری‌اند.
- پنل: `GET /healthz` بدون سکرت (نسخه/دامنه/تعداد سشن).
- محدودیت صادقانه: اگر DNS کاملاً دیوارکشی شود و HTTPS هم بسته باشد، هیچ تونل DNSی کار نمی‌کند. سرعت واقع‌بینانه ده‌ها تا صدها KB/s است و به RTT رزولور بستگی دارد.

تست‌ها: `python3 -m tirexnet_dns selftest` و `python3 tests/test_v2.py` (lossy/bulk/TCP/DoH) و `python3 tests/test_e2e.py`.
