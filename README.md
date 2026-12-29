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

## نصب سرور (یک دستور)
پیش‌نیاز: VPS خارج + دامنه. در Cloudflare (خاکستری/DNS-only):
```
A   ns.t.example.com -> IP سرور
NS  t.example.com    -> ns.t.example.com
```
```bash
curl -fsSL https://raw.githubusercontent.com/humaninindia99-bot/TIREXNET-DNS/main/install.sh | sudo bash -s -- t.example.com 2087
```
پنل: `http://IP:2087` — ساخت کاربر، حجم (GB)، روز، کپی کانفیگ `tirexnet://...#tirexnet`، ریست مصرف، روشن/خاموش، حذف، سابسکریپشن `/sub?token=...` با هدر `Subscription-Userinfo`. پنل فقط کانفیگ اختصاصی tirexnet می‌سازد.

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
