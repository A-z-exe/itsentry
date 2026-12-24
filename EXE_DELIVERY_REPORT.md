# 📦 گزارش تحویل نسخه‌های EXE ویندوز

**تاریخ:** ۲۴ دی ۱۴۰۵ (۲۴ دسامبر ۲۰۲۶)  
**نسخه:** `1.0.2` · تگ: `v1.0.2` · کامیت: `d3d844d`

---

## ✅ رفع خطای CI گیت‌هاب

**مشکل:** دو잡 CI (`Agent` و `Frontend`) در run #6 (`ef30552`) با `failure` تمام شد.

**علت اصلی:** Agent در `ubuntu-latest` با Python 3.11 به دلیل نصب نشدن `psutil` خطای `ModuleNotFoundError` هنگام جمع‌آوری تست‌ها می‌داد.

**رفع:**
- اضافه شدن `pip install psutil>=5.9` به step `Install dependencies` در잡 agent
- اضافه شدن `--tb=short` و `--maxfail=5` به دستور pytest برای خروجی خواناتر
- اضافه شدن `--reporter=verbose` به vitest در Frontend

---

## 🖥️ نسخه‌های EXE ویندوز

سه فایل EXE در پوشه `dist/` ساخته شد:

| EXE | اندازه | حالت | کاربرد |
|-----|-------|------|--------|
| `SentinelManager.exe` | 14.5 MB | سرور | نصب روی سرور شبکه؛ شامل FastAPI + داشبورد React + SQLite + تمام collectors |
| `SentinelAgentAdmin.exe` | 10.7 MB | ادمین شبکه | نصب روی سرورها/سیستم‌های مهم؛ تمام collectors + remote actions فعال |
| `SentinelAgentUser.exe` | 10.7 MB | کاربر شبکه | نصب روی سیستم‌های کاربران؛ فقط پایش، remote actions غیرفعال |

### مشخصات Agent — حالت ادمین شبکه
- تمام 11 daemon thread فعال (network, process, FIM, honeypot, port-scan, USB, DLP, DNS, actions, sender, heartbeat)
- `remote_actions_enabled: true` (در `config.example.yaml`)
- `usb_control_enabled: true`، `dlp_enabled: true`، `dns_monitor_enabled: true`
- `allow_network_isolation: true`

### مشخصات Agent — حالت کاربر شبکه
- `remote_actions_enabled: false` (عدم امکان اجرای دستور از راه دور)
- `usb_control_enabled: false`، `dlp_enabled: false`، `dns_monitor_enabled: false`
- FIM + honeypot + network + process monitor فعال (پایش فقط)
- فایل تنظیمات: `agent/config_user.yaml`

---

## 📂 اسکریپت‌های بیلد (در مخزن)

- `scripts/build_windows_manager.ps1` — بیلد `SentinelManager.exe`
- `scripts/build_windows_agent.ps1` — بیلد `SentinelAgentAdmin.exe` + `SentinelAgentUser.exe`

اجرای دستی:
```powershell
cd C:\شرکت\itsentry
python build_manager.py
python build_agent.py
```

---

## 📋 جدول تحویل

| فایل | مسیریابی | توضیحات |
|------|----------|--------|
| `SentinelManager.exe` | `dist/SentinelManager/SentinelManager.exe` | سرور شبکه |
| `SentinelAgentAdmin.exe` | `dist/SentinelAgentAdmin/SentinelAgentAdmin.exe` | Agent ادمین |
| `SentinelAgentUser.exe` | `dist/SentinelAgentUser/SentinelAgentUser.exe` | Agent کاربر |
| `config_user.yaml` | `agent/config_user.yaml` | تنظیمات حالت کاربر |
| `build_windows_manager.ps1` | `scripts/build_windows_manager.ps1` | بیلد دستی |
| `build_windows_agent.ps1` | `scripts/build_windows_agent.ps1` | بیلد دستی |

---

## 🚀 نحوه نصب روی ویندوز

### نصب سرور (ادمین شبکه)
1. `SentinelManager.exe` را در یک پوشه ثابت روی سرور قرار دهید (مثلاً `C:\Sentinel\Manager`)
2. اجرا: `SentinelManager.exe`
3. داشبورد در `http://localhost:8000` در دسترس است
4. دیتابیس SQLite در کنار EXE ایجاد می‌شود

### نصب Agent — ادمین شبکه
1. `SentinelAgentAdmin.exe` + `config.example.yaml` (با `remote_actions_enabled: true`) را روی سرور/سیستم مهم قرار دهید
2. در `config.yaml` مقادیر `manager_url` و `api_key` را تنظیم کنید
3. اجرا: `SentinelAgentAdmin.exe -c config.yaml`

### نصب Agent — کاربر شبکه
1. `SentinelAgentUser.exe` + `config_user.yaml` را روی سیستم کاربر قرار دهید
2. اجرا: `SentinelAgentUser.exe -c config_user.yaml`
3. Agent فقط پایش می‌کند، دستور از راه دور اجرا نمی‌شود

---

**✅ تمام شد — منتظر تأیید شما هستم**