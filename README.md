# Itsentry — پلتفرم امنیتی سازمانی (ناظر و مدیر پایانه‌ها)

سیستم مانیتورینگ پایانه‌ها (EDR سبک) + شناسایی ترافیک + Honeypot + دستیار هوشمند،
برای شبکه‌های کوچک/متوسط (زیر ۵۰ سیستم، OS ترکیبی ویندوز/لینوکس/مک).

## معماری

```
                        ┌──────────────── سرور مرکزی (LAN) ────────────────┐
                        │  FastAPI + Postgres + Mosquitto(MQTT) + Ollama  │
                        │  Alert Engine ──► Telegram Bot (اعلان فارسی)   │
                        └───────▲────────────────────────────────────────┘
                                  │ MQTT (itsentry/#)  [LAN-only]
 ┌────────────────────────────────┴────────────────────────────────────────┐
 │ agent-win (C# / Windows Service)   agent-posix (Python / Linux+macOS)  │
 │  Heartbeat · NetTelemetry · FIM · Behavior · Honeypot · [LiveResp]     │
 └────────────────────────────────────────────────────────────────────────┘
        honeypot/fake_panel.py — پنل فیک داخلی (IP داخلی، log + alert)
```

## اجزای ریپازیتوری

| مسیر | توضیح |
|---|---|
| `server/` | سرور مرکزی: FastAPI، دریافت رویداد از MQTT، موتور هشدار، خلاصه‌سازی Ollama، بوت تلگرام، audit log زنجیره‌ای |
| `agent-win/` | آژان ویندوز (C#): heartbeat، ترافیک به‌ازای پروسه، FIM، رفتار، honeypot endpoint |
| `agent-posix/` | آژان لینوکس/مک (Python): همان ماژول‌ها با psutil/watchdog |
| `honeypot/` | پنل ادمین فیک داخلی + راهنمای VM honeypot |
| `schema/events.md` | **سکیمه مشترک رویدادها** — منبع حقیقت برای همه اجزا |

## شروع سریع (فاز ۰ — MVP)

```bash
# ۱) استک سرور (Mosquitto + Postgres + Ollama + API)
docker compose up -d emqx postgres ollama
docker compose run --rm ollama ollama pull qwen2.5:7b   # یک‌بار
docker compose up -d itsentry-server

# ۲) آژان ویندوز روی سیستم کارمند
cd agent-win && dotnet build && itsentry.exe  (یا sc create itsentry-agent binPath=...)
# appsettings.json را با آدرس سرور پر کنید

# ۳) آژان لینوکس/مک
cd agent-posix && pip install -r requirements.txt && sudo python agent.py -c config.json

# ۴) تست pipeline
curl http://<server>:8000/api/hosts
```

پس از هر heartbeat، هاست در داشبورد ظاهر می‌شود؛ هشدارها به تلگرام ارسال می‌شوند.

## قوانین هشدار (Alert Engine)

| رویداد | دسته | شدت |
|---|---|---|
| ترافیک خروجی ۶۰ ثانیه > آستانه | `TRAFFIC_SPIKE` | warning |
| تلاش به پنل حساس (لیست policy داخل آژان) | `PANEL_ACCESS_ATTEMPT` | critical |
| تغییر فایل در مسیر حساس (FIM) | `FIM_VIOLATION` | high |
| دسترسی/اجرای فایل honeypot (canary) | `HONEYPOT_TOUCHED` | critical |
| پروسه مشکوک (powershell/mshta/certutil/...) | `SUSPICIOUS_PROC` | medium |
| (فاز بعد) تطبیق YARA | `MALWARE` | high |
| (فاز بعد) ساخت admin جدید | `PRIVILEGE_ESCALATION` | high |

## امنیت و اعتماد

- MQTT: production با **mTLS** (گواهی CA سازمانی، سرور CA)؛ نسخه dev این ریپو plaintext روی LAN
- دستورات سرور→آژان **امضاداری** (فاز ۲)
- **Audit log زنجیره‌ای hash** در `audit_log` (دستکاری‌ناپذیر)
- Ollama افلاین روی سرور؛ داده حساس شبکه را ترک نمی‌کند

## یادداشت حقوقی (مهم)

آژان به‌صورت سرویس بک‌گراند بدون UI اجرا می‌شود (استاندارد هر EDR).
ماژول **Live Response / مشاهده صفحه** فقط **درخواستی** (هنگام رخداد) است و تمام
نشست‌ها در audit log ثبت و واترمارک می‌شوند. **مستمر و پنهان نگه‌داری نشود.**
پیشنهاد: در سیاست امنیتی شرکت و NDA کارکنان، وجود مانیتورینگ پایانه‌ها و
دسترسی اضطراری تیم امنیت هنگام رخداد، **شفاف‌سازی** شود. (قانون حمایت از داده‌های شخصی)

## نقشه راه

- [x] فاز ۰: heartbeat + net.sample + alert pipeline + تلگرام (این اسکلت)
- [ ] فاز ۱: داشبورد + FIM دقیق (hash + process سازنده) + YARA
- [ ] فاز ۲: Honeypot endpoint/VM + بلاک WFP + امضای دستورات
- [ ] فاز ۳: Live Response (صفحه/کنسول با آدیت و واترمارک)
- [ ] فاز ۴: پرس‌وجوی طبیعی فارسی به سرور (LLM → SQL)
